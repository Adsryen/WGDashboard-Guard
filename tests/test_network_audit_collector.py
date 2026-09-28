import errno
import json
import pathlib
import socket
import struct
import sys
import tempfile
import types
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock


PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE_ROOT = PROJECT_ROOT / "src"
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))

from network_audit.agent_protocol import AUDIT_CONFIG_VERSION, AuditAgentConfig, AuditPeerSnapshot
from network_audit.collector import (
    AuditCollector,
    AuditCollectorRuntime,
    AdapterCapability,
    CollectorCapabilityError,
    BACKPRESSURE_ERROR,
    NETLINK_ENOBUFS,
    NETLINK_OVERFLOW_ERROR,
    NflogSocketAdapter,
    Pyroute2ConntrackAdapter,
    _AuditServiceWriter,
    _netlink_multicast_mask,
    decode_conntrack_message,
    decode_nflog_datagram,
)
from network_audit.correlation import FlowCorrelator
from network_audit.health import (
    ConfigSyncStatus,
    HealthSnapshot,
    HealthStatus,
    read_health_snapshot,
    write_config_sync_snapshot,
    write_health_snapshot,
)
from network_audit.models import ConntrackEvent, ConntrackEventType, FlowKey, NflogEvent
from network_audit.spool import SPOOL_CHUNK_SIZE, AuditSpool
from network_audit.validation import AuditDecision, AuditObservation, AuditValidationError


PUBLIC_KEY = "A" * 43 + "="
BASE_TIME = datetime(2026, 8, 19, 12, 0, tzinfo=timezone.utc)


def audit_config(**overrides):
    peer = AuditPeerSnapshot(
        configuration_name="office",
        public_key=PUBLIC_KEY,
        peer_name="alice",
        tunnel_address="10.10.0.2",
    )
    payload = {
        "version": AUDIT_CONFIG_VERSION,
        "generation": 9,
        "interface_name": "wg0",
        "mode": "all",
        "peers": (peer,),
        "managed_tunnel_addresses": (peer.tunnel_address,),
        "observation_nflog_group": 100,
        "policy_allowed_nflog_group": 101,
        "policy_denied_nflog_group": 102,
    }
    payload.update(overrides)
    return AuditAgentConfig(**payload)


def flow(**overrides):
    payload = {
        "source_address": "10.10.0.2",
        "destination_address": "198.51.100.20",
        "protocol": "tcp",
        "source_port": 43123,
        "destination_port": 443,
        "zone": 0,
    }
    payload.update(overrides)
    return FlowKey(**payload)


def observation(**overrides):
    payload = {
        "configuration_name": "office",
        "peer_public_key": PUBLIC_KEY,
        "peer_name_snapshot": "alice",
        "tunnel_address": "10.10.0.2",
        "destination_address": "198.51.100.20",
        "protocol": "tcp",
        "destination_port": 443,
        "decision": "policy_allowed",
        "observed_at": BASE_TIME,
        "connection_increment": 1,
        "bytes_from_peer": 12,
        "bytes_to_peer": 6,
    }
    payload.update(overrides)
    return AuditObservation(**payload)


class EventModelTest(unittest.TestCase):
    def test_flow_key_correlation_is_bidirectional_without_payload(self):
        original = flow()

        self.assertEqual(original.correlation_key, original.reverse().correlation_key)
        self.assertEqual(4, original.family)
        self.assertNotIn("payload", original.__dataclass_fields__)
        self.assertNotIn("raw_message", ConntrackEvent.__dataclass_fields__)
        self.assertNotIn("packet", NflogEvent.__dataclass_fields__)

    def test_event_models_validate_icmp_and_counter_metadata(self):
        icmp_flow = flow(protocol="icmp", source_port=None, destination_port=None)
        event = ConntrackEvent("new", icmp_flow, BASE_TIME, bytes_original=2, bytes_reply=3)

        self.assertEqual(ConntrackEventType.NEW, event.event_type)
        with self.assertRaises(AuditValidationError):
            flow(protocol="icmp", source_port=8, destination_port=None)
        with self.assertRaises(AuditValidationError):
            ConntrackEvent("new", flow(), BASE_TIME, bytes_original=-1)


class FlowCorrelationTest(unittest.TestCase):
    def test_denial_wins_over_allow_and_emits_one_observation(self):
        correlator = FlowCorrelator(timedelta(seconds=5))
        connection = flow()
        correlator.consume_conntrack(ConntrackEvent("new", connection, BASE_TIME), audit_config())
        correlator.consume_nflog(NflogEvent(connection.reverse(), "policy_allowed", BASE_TIME + timedelta(seconds=1)))
        correlator.consume_nflog(NflogEvent(connection, "policy_denied", BASE_TIME + timedelta(seconds=2)))
        correlator.consume_conntrack(
            ConntrackEvent("destroy", connection, BASE_TIME + timedelta(seconds=3), 42, 18),
            audit_config(),
        )

        observations = correlator.expire(BASE_TIME + timedelta(seconds=5))

        self.assertEqual(1, len(observations))
        self.assertEqual(AuditDecision.POLICY_DENIED, observations[0].decision)
        self.assertEqual((42, 18), (observations[0].bytes_from_peer, observations[0].bytes_to_peer))
        self.assertEqual(0, correlator.stats.incomplete_flows)

    def test_out_of_order_verdict_and_missing_destroy_use_one_fallback_window(self):
        correlator = FlowCorrelator(timedelta(seconds=3))
        connection = flow()
        correlator.consume_nflog(NflogEvent(connection, "policy_allowed", BASE_TIME))
        correlator.consume_conntrack(ConntrackEvent("new", connection, BASE_TIME + timedelta(seconds=1)), audit_config())

        observations = correlator.expire(BASE_TIME + timedelta(seconds=4))

        self.assertEqual([AuditDecision.POLICY_ALLOWED], [item.decision for item in observations])
        self.assertEqual(1, correlator.stats.correlation_timeouts)
        self.assertEqual(1, correlator.stats.incomplete_flows)

    def test_ipv6_udp_and_icmp_fallbacks_are_supported(self):
        for protocol, source_port, destination_port in (("udp", 50000, 53), ("icmp", None, None)):
            with self.subTest(protocol=protocol):
                correlator = FlowCorrelator(timedelta(seconds=1))
                connection = flow(
                    source_address="2001:db8:1::2",
                    destination_address="2001:db8:2::20",
                    protocol=protocol,
                    source_port=source_port,
                    destination_port=destination_port,
                )
                ipv6_config = audit_config(
                    peers=(AuditPeerSnapshot("office", PUBLIC_KEY, "alice", "2001:db8:1::2"),),
                    managed_tunnel_addresses=("2001:db8:1::2",),
                )
                correlator.consume_conntrack(ConntrackEvent("new", connection, BASE_TIME), ipv6_config)

                observations = correlator.expire(BASE_TIME + timedelta(seconds=1))

                self.assertEqual(AuditDecision.FORWARD_OBSERVED, observations[0].decision)
                self.assertEqual(destination_port, observations[0].destination_port)

    def test_managed_mode_ignores_unmanaged_peer_flows(self):
        peer = AuditPeerSnapshot("office", PUBLIC_KEY, "alice", "10.10.0.2")
        bob = AuditPeerSnapshot("office", "B" * 43 + "=", "bob", "10.10.0.3")
        managed = audit_config(mode="managed", peers=(peer, bob), managed_tunnel_addresses=(peer.tunnel_address,))
        correlator = FlowCorrelator(timedelta(seconds=1))

        correlator.consume_conntrack(
            ConntrackEvent("new", flow(source_address="10.10.0.3"), BASE_TIME),
            managed,
        )

        self.assertEqual([], correlator.expire(BASE_TIME + timedelta(seconds=1)))


class AuditSpoolTest(unittest.TestCase):
    def test_capacity_evicts_oldest_record_and_persists_only_observation_fields(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(
                pathlib.Path(temporary_directory) / "spool.db",
                max_records=2,
                max_bytes=4096,
                max_payload_bytes=1024,
            )
            try:
                spool.enqueue(observation(destination_address="198.51.100.1"), BASE_TIME)
                spool.enqueue(observation(destination_address="198.51.100.2"), BASE_TIME)
                spool.enqueue(observation(destination_address="198.51.100.3"), BASE_TIME)

                items = spool.due_items(BASE_TIME)
                stored_payload = json.loads(spool._connection.execute("SELECT Payload FROM AuditSpoolItems LIMIT 1").fetchone()[0])
                self.assertEqual(["198.51.100.2", "198.51.100.3"], [item.observation.destination_address for item in items])
                self.assertEqual(1, spool.stats().dropped_records)
                self.assertEqual(set(observation().__dict__), set(stored_payload))
                self.assertFalse({"payload", "url", "cookie", "raw_message"} & set(stored_payload))
            finally:
                spool.close()

    def test_retry_keeps_the_record_until_writer_recovers(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            try:
                spool.enqueue(observation(), BASE_TIME)
                retry_time = BASE_TIME + timedelta(seconds=10)
                self.assertEqual(0, spool.flush(lambda item: (_ for _ in ()).throw(RuntimeError("database unavailable")), now=BASE_TIME, retry_at=retry_time))
                self.assertEqual(0, len(spool.due_items(BASE_TIME + timedelta(seconds=9))))
                self.assertEqual(1, spool.due_items(retry_time)[0].attempts)
                received = []
                self.assertEqual(1, spool.flush(received.append, now=retry_time))
                self.assertEqual([observation()], received)
                self.assertEqual(0, spool.stats().records)
            finally:
                spool.close()

    def test_oversized_item_is_dropped_without_inserting_unbounded_data(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db", max_bytes=256, max_payload_bytes=128)
            try:
                result = spool.enqueue(observation(peer_name_snapshot="x" * 200), BASE_TIME)
                self.assertIsNone(result.item_id)
                self.assertEqual(1, spool.stats().dropped_records)
                self.assertEqual(0, spool.stats().records)
            finally:
                spool.close()


class CollectorHealthTest(unittest.TestCase):
    def test_audit_service_writer_retries_initialization_after_database_failure(self):
        from network_audit.service import NetworkAuditServiceError

        received = []

        class WorkingService:
            def record_observation(self, item):
                received.append(item)

        with mock.patch(
            "network_audit.service.NetworkAuditService",
            side_effect=[NetworkAuditServiceError("audit database is unavailable"), WorkingService()],
        ) as service:
            writer = _AuditServiceWriter()
            with self.assertRaises(NetworkAuditServiceError):
                writer(observation())
            writer(observation())

        self.assertEqual(2, service.call_count)
        self.assertEqual([observation()], received)

    def test_collector_degrades_on_write_failure_and_writes_atomic_snapshot(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            health_path = pathlib.Path(temporary_directory) / "health.json"
            try:
                collector = AuditCollector(
                    audit_config(),
                    spool,
                    lambda item: (_ for _ in ()).throw(RuntimeError("database unavailable")),
                    health_path=health_path,
                    now=BASE_TIME,
                )
                connection = flow()
                collector.handle_conntrack(ConntrackEvent("new", connection, BASE_TIME))
                collector.handle_nflog(NflogEvent(connection, "policy_allowed", BASE_TIME))
                collector.expire(BASE_TIME + timedelta(seconds=5))
                collector.flush(BASE_TIME + timedelta(seconds=5))
                snapshot = collector.write_health()

                self.assertEqual(HealthStatus.DEGRADED, snapshot.status)
                self.assertEqual("audit database unavailable", snapshot.last_error)
                self.assertEqual(snapshot, read_health_snapshot(health_path))
                self.assertEqual(1, snapshot.spool_records)
                self.assertEqual(1, snapshot.write_failures)
                self.assertEqual(BASE_TIME + timedelta(seconds=5), snapshot.last_write_failure_at)
            finally:
                spool.close()

    def failing_collector(self, spool, **overrides):
        payload = {
            "retry_delay": timedelta(seconds=1),
            "now": BASE_TIME,
        }
        payload.update(overrides)
        return AuditCollector(
            audit_config(),
            spool,
            lambda item: (_ for _ in ()).throw(RuntimeError("database unavailable")),
            **payload,
        )

    def prime_one_failing_observation(self, collector):
        connection = flow()
        collector.handle_conntrack(ConntrackEvent("new", connection, BASE_TIME))
        collector.handle_nflog(NflogEvent(connection, "policy_allowed", BASE_TIME))
        collector.expire(BASE_TIME + timedelta(seconds=5))

    def test_repeated_write_failures_refresh_the_timestamp_and_accumulate_the_counter(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            try:
                collector = self.failing_collector(spool)
                self.prime_one_failing_observation(collector)

                collector.flush(BASE_TIME + timedelta(seconds=5))
                self.assertEqual(1, collector.write_failures)
                self.assertEqual(BASE_TIME + timedelta(seconds=5), collector.last_write_failure_at)

                collector.flush(BASE_TIME + timedelta(seconds=10))
                self.assertEqual(2, collector.write_failures)
                self.assertEqual(BASE_TIME + timedelta(seconds=10), collector.last_write_failure_at)
            finally:
                spool.close()

    def test_recovered_writes_keep_the_counter_and_the_failure_timestamp_latched(self):
        # Recovery must not erase the evidence: the counter stays monotonic and the timestamp
        # stays at the last real failure. Alerts distinguish present from past on the timestamp.
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            try:
                collector = self.failing_collector(spool)
                self.prime_one_failing_observation(collector)
                collector.flush(BASE_TIME + timedelta(seconds=5))

                collector.writer = lambda item: None
                collector.flush(BASE_TIME + timedelta(seconds=10))
                snapshot = collector.health_snapshot()

                self.assertEqual(1, snapshot.write_failures)
                self.assertEqual(BASE_TIME + timedelta(seconds=5), snapshot.last_write_failure_at)
                self.assertEqual(HealthStatus.HEALTHY, snapshot.status)
                self.assertEqual(0, snapshot.spool_records)
            finally:
                spool.close()

    def test_write_health_publishes_the_failure_timestamp_through_the_snapshot_file(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            health_path = pathlib.Path(temporary_directory) / "health.json"
            try:
                collector = self.failing_collector(spool, health_path=health_path)
                self.prime_one_failing_observation(collector)
                collector.flush(BASE_TIME + timedelta(seconds=5))
                collector.write_health()

                stored = json.loads(health_path.read_text(encoding="utf-8"))
                self.assertEqual((BASE_TIME + timedelta(seconds=5)).isoformat(), stored["last_write_failure_at"])
                self.assertEqual(
                    BASE_TIME + timedelta(seconds=5),
                    read_health_snapshot(health_path).last_write_failure_at,
                )
            finally:
                spool.close()

    def test_health_snapshot_rejects_unknown_fields_and_replaces_existing_file(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            health_path = pathlib.Path(temporary_directory) / "health.json"
            healthy = HealthSnapshot(HealthStatus.HEALTHY, BASE_TIME)
            failed = HealthSnapshot(HealthStatus.FAILED, BASE_TIME, last_error="NFLOG unavailable")
            write_health_snapshot(health_path, healthy)
            write_health_snapshot(health_path, failed)

            self.assertEqual(failed, read_health_snapshot(health_path))
            with self.assertRaises(AuditValidationError):
                HealthSnapshot.from_payload({**failed.to_payload(), "raw_packet": "secret"})

    def test_collector_merges_failed_config_sync_status_without_mutating_its_health_file(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            sync_status_path = pathlib.Path(temporary_directory) / "sync.json"
            try:
                write_config_sync_snapshot(
                    sync_status_path,
                    {
                        "status": "failed",
                        "updated_at": BASE_TIME,
                        "generation": 17,
                        "error": "network audit agent is unavailable",
                    },
                )
                snapshot = AuditCollector(
                    audit_config(),
                    spool,
                    lambda _item: None,
                    sync_status_path=sync_status_path,
                    now=BASE_TIME,
                ).health_snapshot()

                self.assertEqual(HealthStatus.DEGRADED, snapshot.status)
                self.assertEqual(ConfigSyncStatus.FAILED, snapshot.config_sync_status)
                self.assertEqual(17, snapshot.config_sync_generation)
                self.assertEqual("network audit agent is unavailable", snapshot.config_sync_error)
            finally:
                spool.close()


class HealthSnapshotNetlinkOverrunsTest(unittest.TestCase):
    def test_new_field_round_trips_through_payload(self):
        snapshot = HealthSnapshot(
            HealthStatus.DEGRADED, BASE_TIME,
            netlink_overruns=17, last_error=NETLINK_OVERFLOW_ERROR,
        )

        payload = snapshot.to_payload()

        self.assertEqual(17, payload["netlink_overruns"])
        self.assertEqual(snapshot, HealthSnapshot.from_payload(payload))

    def test_old_format_payload_without_new_field_reads_zero(self):
        payload = HealthSnapshot(HealthStatus.HEALTHY, BASE_TIME, netlink_overruns=9).to_payload()
        del payload["netlink_overruns"]

        self.assertEqual(0, HealthSnapshot.from_payload(payload).netlink_overruns)

    def test_unknown_field_still_rejected(self):
        payload = HealthSnapshot(HealthStatus.HEALTHY, BASE_TIME).to_payload()

        with self.assertRaises(AuditValidationError):
            HealthSnapshot.from_payload({**payload, "raw_packet": "secret"})


class HealthSnapshotWriteFailureTest(unittest.TestCase):
    def test_new_field_round_trips_through_payload(self):
        failed_at = BASE_TIME + timedelta(seconds=5)
        snapshot = HealthSnapshot(
            HealthStatus.DEGRADED, BASE_TIME,
            write_failures=7, last_write_failure_at=failed_at, last_error="audit database unavailable",
        )

        payload = snapshot.to_payload()

        self.assertEqual(failed_at.isoformat(), payload["last_write_failure_at"])
        self.assertEqual(snapshot, HealthSnapshot.from_payload(payload))

    def test_old_format_payload_without_new_field_reads_none(self):
        payload = HealthSnapshot(HealthStatus.HEALTHY, BASE_TIME, write_failures=9).to_payload()
        del payload["last_write_failure_at"]

        snapshot = HealthSnapshot.from_payload(payload)

        self.assertIsNone(snapshot.last_write_failure_at)
        self.assertEqual(9, snapshot.write_failures)

    def test_a_null_timestamp_is_valid(self):
        snapshot = HealthSnapshot.from_payload(
            {**HealthSnapshot(HealthStatus.HEALTHY, BASE_TIME).to_payload(), "last_write_failure_at": None}
        )

        self.assertIsNone(snapshot.last_write_failure_at)

    def test_naive_and_non_iso_timestamps_are_rejected(self):
        with self.assertRaises(AuditValidationError):
            HealthSnapshot(HealthStatus.HEALTHY, BASE_TIME, last_write_failure_at=BASE_TIME.replace(tzinfo=None))
        with self.assertRaises(AuditValidationError):
            HealthSnapshot.from_payload(
                {**HealthSnapshot(HealthStatus.HEALTHY, BASE_TIME).to_payload(), "last_write_failure_at": "yesterday"}
            )


class AdapterCapabilityTest(unittest.TestCase):
    def test_conntrack_subscription_includes_new_update_and_destroy_groups(self):
        self.assertEqual(7, _netlink_multicast_mask((1, 2, 3)))

    def test_conntrack_reports_missing_optional_dependency_without_import_failure(self):
        with mock.patch("network_audit.collector.importlib.util.find_spec", return_value=None):
            capability = Pyroute2ConntrackAdapter().capability()

        self.assertFalse(capability.available)
        self.assertEqual("pyroute2 is not installed", capability.detail)

    def test_nflog_decoder_keeps_only_flow_metadata_and_fixed_decision(self):
        def attribute(attribute_type, value):
            length = 4 + len(value)
            padding = b"\x00" * ((4 - length % 4) % 4)
            return struct.pack("=HH", length, attribute_type) + value + padding

        ipv4_tcp = bytes((0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 10, 0, 2, 198, 51, 100, 20))
        tcp_header = struct.pack("!HH", 43123, 443) + b"application-secret"
        attributes = b"".join((
            attribute(9, ipv4_tcp + tcp_header),
            attribute(10, b"wgd-audit:policy_allowed\x00"),
        ))
        netlink_length = 16 + 4 + len(attributes)
        datagram = (
            struct.pack("=IHHII", netlink_length, 1024, 0, 0, 0)
            + bytes((socket.AF_INET, 0)) + struct.pack("!H", 101)
            + attributes
        )

        events = decode_nflog_datagram(datagram, accepted_groups={100, 101, 102}, now=BASE_TIME)

        self.assertEqual(1, len(events))
        self.assertEqual(AuditDecision.POLICY_ALLOWED, events[0].decision)
        self.assertEqual(flow(), events[0].flow)
        self.assertNotIn("application-secret", repr(events[0]))

    def test_nflog_decoder_discards_unknown_prefix_and_truncated_packets(self):
        self.assertEqual([], decode_nflog_datagram(b"\x00" * 7, accepted_groups={100}, now=BASE_TIME))

    def test_conntrack_decoder_maps_original_tuple_and_counters_without_raw_message(self):
        message = {
            "header": {"type": 0, "flags": 1024},
            "attrs": [
                ["CTA_TUPLE_ORIG", {"attrs": [
                    ["CTA_TUPLE_IP", {"attrs": [["CTA_IP_V4_SRC", "10.10.0.2"], ["CTA_IP_V4_DST", "198.51.100.20"]]}],
                    ["CTA_TUPLE_PROTO", {"attrs": [["CTA_PROTO_NUM", 6], ["CTA_PROTO_SRC_PORT", 43123], ["CTA_PROTO_DST_PORT", 443]]}],
                ]}],
                ["CTA_COUNTERS_ORIG", {"attrs": [["CTA_COUNTERS_BYTES", 120]]}],
                ["CTA_COUNTERS_REPLY", {"attrs": [["CTA_COUNTERS_BYTES", 44]]}],
                ["CTA_ZONE", 3],
            ],
        }

        event = decode_conntrack_message(message, now=BASE_TIME)

        self.assertEqual(ConntrackEvent("new", flow(zone=3), BASE_TIME, 120, 44), event)

    def test_nflog_subscription_mode_uses_the_kernel_packed_six_byte_layout(self):
        adapter = NflogSocketAdapter({100})
        message = adapter._configuration_message(
            family=socket.AF_UNSPEC,
            resource_id=100,
            attributes=[adapter._attribute(adapter._NFULA_CFG_MODE, struct.pack("!IBx", 64, adapter._NFULNL_COPY_PACKET))],
            sequence=1,
        )
        attributes = list(adapter._configuration_attributes(message))

        self.assertEqual([(adapter._NFULA_CFG_MODE, struct.pack("!IBx", 64, adapter._NFULNL_COPY_PACKET))], attributes)


class FakeNetlinkSocket:
    def __init__(self, results):
        self.results = list(results)
        self.bound_address = None
        self.sent_messages = []
        self.closed = False

    def bind(self, address):
        self.bound_address = address

    def sendto(self, message, address):
        self.sent_messages.append(message)

    def recv(self, size):
        result = self.results.pop(0)
        if isinstance(result, BaseException):
            raise result
        return result

    def close(self):
        self.closed = True


def _fake_socket_module(sockets):
    module = mock.Mock()
    module.AF_UNSPEC = 0
    module.AF_NETLINK = 16
    module.AF_INET = 2
    module.AF_INET6 = 10
    module.SOCK_RAW = 3
    queue = list(sockets)
    module.socket = lambda *arguments: queue.pop(0)
    return module


class ConntrackNetlinkOverrunsTest(unittest.TestCase):
    def _fake_pyroute2_modules(self, messages):
        pyroute2 = types.ModuleType("pyroute2")
        netlink = types.ModuleType("pyroute2.netlink")
        nfnetlink = types.ModuleType("pyroute2.netlink.nfnetlink")
        nfctsocket = types.ModuleType("pyroute2.netlink.nfnetlink.nfctsocket")
        nfnetlink.NFNLGRP_CONNTRACK_NEW = 1
        nfnetlink.NFNLGRP_CONNTRACK_UPDATE = 2
        nfnetlink.NFNLGRP_CONNTRACK_DESTROY = 3

        class Marshal:
            def parse(self, datagram, offset):
                return list(messages)

        class AsyncNFCTSocket:
            def __init__(self):
                self.marshal = Marshal()
                self.closed = False

            def close(self):
                self.closed = True

        nfctsocket.AsyncNFCTSocket = AsyncNFCTSocket
        pyroute2.netlink = netlink
        netlink.nfnetlink = nfnetlink
        netlink.nfctsocket = nfctsocket
        return {
            "pyroute2": pyroute2,
            "pyroute2.netlink": netlink,
            "pyroute2.netlink.nfnetlink": nfnetlink,
            "pyroute2.netlink.nfnetlink.nfctsocket": nfctsocket,
        }

    def _conntrack_message(self):
        return {
            "header": {"type": 0, "flags": 1024},
            "attrs": [
                ["CTA_TUPLE_ORIG", {"attrs": [
                    ["CTA_TUPLE_IP", {"attrs": [["CTA_IP_V4_SRC", "10.10.0.2"], ["CTA_IP_V4_DST", "198.51.100.20"]]}],
                    ["CTA_TUPLE_PROTO", {"attrs": [["CTA_PROTO_NUM", 6], ["CTA_PROTO_SRC_PORT", 43123], ["CTA_PROTO_DST_PORT", 443]]}],
                ]}],
                ["CTA_COUNTERS_ORIG", {"attrs": [["CTA_COUNTERS_BYTES", 120]]}],
                ["CTA_COUNTERS_REPLY", {"attrs": [["CTA_COUNTERS_BYTES", 44]]}],
                ["CTA_ZONE", 3],
            ],
        }

    def test_recv_enobufs_counts_overrun_and_keeps_draining(self):
        datagram = b"\x00" * 64
        fake_socket = FakeNetlinkSocket([
            OSError(NETLINK_ENOBUFS, "No buffer space available"),
            datagram,
            datagram,
        ])
        adapter = Pyroute2ConntrackAdapter()
        with mock.patch.object(Pyroute2ConntrackAdapter, "capability", return_value=AdapterCapability(True)), \
                mock.patch.dict(sys.modules, self._fake_pyroute2_modules([self._conntrack_message()])), \
                mock.patch("network_audit.collector.socket", _fake_socket_module([fake_socket])):
            events = adapter.events()
            first = next(events)
            second = next(events)

        self.assertEqual(1, adapter.overruns)
        self.assertEqual((0, 7), fake_socket.bound_address)
        self.assertEqual(ConntrackEvent("new", flow(zone=3), first.observed_at, 120, 44), first)
        self.assertEqual(ConntrackEvent("new", flow(zone=3), second.observed_at, 120, 44), second)

    def test_recv_other_oerror_stays_fatal_without_overrun_count(self):
        fake_socket = FakeNetlinkSocket([OSError(errno.EBADF, "Bad file descriptor")])
        adapter = Pyroute2ConntrackAdapter()
        with mock.patch.object(Pyroute2ConntrackAdapter, "capability", return_value=AdapterCapability(True)), \
                mock.patch.dict(sys.modules, self._fake_pyroute2_modules([])), \
                mock.patch("network_audit.collector.socket", _fake_socket_module([fake_socket])):
            with self.assertRaises(CollectorCapabilityError) as context:
                next(adapter.events())

        self.assertEqual("conntrack subscription is unavailable", str(context.exception))
        self.assertEqual(0, adapter.overruns)
        self.assertTrue(fake_socket.closed)


class NflogNetlinkOverrunsTest(unittest.TestCase):
    def _ack(self, sequence):
        return struct.pack("=IHHII", 20, 2, 0, sequence, 0) + struct.pack("=i", 0)

    def _datagram(self, prefix, group):
        def attribute(attribute_type, value):
            length = 4 + len(value)
            padding = (4 - length % 4) % 4
            return struct.pack("=HH", length, attribute_type) + value + b"\x00" * padding

        ipv4_tcp = bytes((0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 10, 0, 2, 198, 51, 100, 20))
        tcp_header = struct.pack("!HH", 43123, 443)
        attributes = b"".join((
            attribute(9, ipv4_tcp + tcp_header),
            attribute(10, prefix.encode("ascii") + b"\x00"),
        ))
        netlink_length = 16 + 4 + len(attributes)
        return (
            struct.pack("=IHHII", netlink_length, 1024, 0, 0, 0)
            + bytes((socket.AF_INET, 0))
            + struct.pack("!H", group)
            + attributes
        )

    def test_recv_enobufs_counts_overrun_and_keeps_draining(self):
        datagram = self._datagram("wgd-audit:policy_denied", 102)
        fake_socket = FakeNetlinkSocket([
            self._ack(1),
            self._ack(2),
            self._ack(3),
            OSError(NETLINK_ENOBUFS, "No buffer space available"),
            datagram,
            datagram,
        ])
        adapter = NflogSocketAdapter({102})
        with mock.patch("network_audit.collector.socket", _fake_socket_module([fake_socket, fake_socket])):
            events = adapter.events()
            first = next(events)
            second = next(events)

        self.assertEqual(1, adapter.overruns)
        self.assertEqual((0, 0), fake_socket.bound_address)
        self.assertEqual(AuditDecision.POLICY_DENIED, first.decision)
        self.assertEqual(flow(), first.flow)
        self.assertEqual(AuditDecision.POLICY_DENIED, second.decision)

    def test_configure_socket_failure_stays_fatal_without_overrun_count(self):
        fake_socket = FakeNetlinkSocket([
            self._ack(1),
            OSError(errno.EBADF, "Bad file descriptor"),
        ])
        adapter = NflogSocketAdapter({102})
        with mock.patch("network_audit.collector.socket", _fake_socket_module([fake_socket, fake_socket])):
            with self.assertRaises(CollectorCapabilityError) as context:
                next(adapter.events())

        self.assertEqual("NFLOG subscription is unavailable", str(context.exception))
        self.assertEqual(0, adapter.overruns)
        self.assertTrue(fake_socket.closed)


class CollectorRuntimeTest(unittest.TestCase):
    def test_runtime_marks_failed_and_writes_health_before_missing_adapter_exits(self):
        class UnavailableAdapter:
            def capability(self):
                return AdapterCapability(False, "test adapter unavailable")

            def events(self):
                return iter(())

        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            health_path = pathlib.Path(temporary_directory) / "health.json"
            try:
                collector = AuditCollector(audit_config(), spool, lambda _item: None, health_path=health_path, now=BASE_TIME)
                runtime = AuditCollectorRuntime(collector, UnavailableAdapter(), UnavailableAdapter(), health_interval=timedelta(0))

                with self.assertRaises(CollectorCapabilityError):
                    runtime.run()

                snapshot = read_health_snapshot(health_path)
                self.assertEqual(HealthStatus.FAILED, snapshot.status)
                self.assertEqual("collector failed", snapshot.last_error)
            finally:
                spool.close()

    def test_runtime_preserves_source_failure_health_without_relabeling_it_as_config_failure(self):
        class FailingAdapter:
            def capability(self):
                return AdapterCapability(True)

            def events(self):
                raise CollectorCapabilityError("source stopped")
                yield  # pragma: no cover

        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            health_path = pathlib.Path(temporary_directory) / "health.json"
            try:
                collector = AuditCollector(audit_config(), spool, lambda _item: None, health_path=health_path, now=BASE_TIME)
                runtime = AuditCollectorRuntime(collector, FailingAdapter(), FailingAdapter(), health_interval=timedelta(0))

                with self.assertRaises(CollectorCapabilityError):
                    runtime.run()

                self.assertEqual("collector failed", read_health_snapshot(health_path).last_error)
            finally:
                spool.close()

    def test_runtime_netlink_overruns_sums_adapter_counters_with_getattr_tolerance(self):
        class CountingAdapter:
            overruns = 3

        class UninstrumentedAdapter:
            pass

        runtime = AuditCollectorRuntime(mock.Mock(), CountingAdapter(), UninstrumentedAdapter())

        self.assertEqual(3, runtime._netlink_overruns())


class SettleNetlinkOverrunsTest(unittest.TestCase):
    def _collector(self, spool, writer=None):
        return AuditCollector(
            audit_config(),
            spool,
            writer if writer is not None else (lambda _item: None),
            now=BASE_TIME,
        )

    def test_new_delta_degrades_with_fixed_error_and_reports_in_snapshot(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            try:
                collector = self._collector(spool)
                collector.settle_netlink_overruns(3)

                self.assertEqual(HealthStatus.DEGRADED, collector.status)
                self.assertEqual(NETLINK_OVERFLOW_ERROR, collector.last_error)
                self.assertEqual(3, collector.netlink_overruns)
                self.assertEqual(3, collector.health_snapshot().netlink_overruns)
            finally:
                spool.close()

    def test_repeated_tick_without_new_delta_and_empty_spool_heals(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            try:
                collector = self._collector(spool)
                collector.settle_netlink_overruns(3)
                collector.settle_netlink_overruns(3)

                self.assertEqual(HealthStatus.HEALTHY, collector.status)
                self.assertIsNone(collector.last_error)
                self.assertEqual(3, collector.netlink_overruns)
            finally:
                spool.close()

    def test_failed_status_is_not_overwritten_by_overrun_degrade(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            try:
                collector = self._collector(spool)
                collector.mark_failed("collector failed")
                collector.settle_netlink_overruns(4)

                self.assertEqual(HealthStatus.FAILED, collector.status)
                self.assertEqual("collector failed", collector.last_error)
                self.assertEqual(4, collector.netlink_overruns)
            finally:
                spool.close()

    def test_self_heal_waits_while_write_failures_remain(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            try:
                collector = self._collector(
                    spool,
                    writer=lambda _item: (_ for _ in ()).throw(RuntimeError("database unavailable")),
                )
                spool.enqueue(observation(), BASE_TIME)
                collector.flush(BASE_TIME + timedelta(seconds=5))
                collector.settle_netlink_overruns(1)
                collector.settle_netlink_overruns(1)

                self.assertEqual(1, collector.write_failures)
                self.assertEqual(HealthStatus.DEGRADED, collector.status)
                self.assertEqual(NETLINK_OVERFLOW_ERROR, collector.last_error)
            finally:
                spool.close()

    def test_self_heal_waits_until_spool_is_drained(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            try:
                collector = self._collector(spool)
                spool.enqueue(observation(), BASE_TIME)
                collector.settle_netlink_overruns(1)
                collector.settle_netlink_overruns(1)

                self.assertEqual(HealthStatus.DEGRADED, collector.status)

                collector.spool.flush(lambda _item: None, now=BASE_TIME + timedelta(seconds=5))
                collector.settle_netlink_overruns(1)

                self.assertEqual(HealthStatus.HEALTHY, collector.status)
                self.assertIsNone(collector.last_error)
            finally:
                spool.close()

    def test_counter_wraparound_is_clamped_to_last_seen(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            try:
                collector = self._collector(spool)
                collector.settle_netlink_overruns(5)
                collector.settle_netlink_overruns(2)

                self.assertEqual(5, collector.netlink_overruns)
                self.assertEqual(HealthStatus.HEALTHY, collector.status)
                self.assertIsNone(collector.last_error)
            finally:
                spool.close()




class SpoolBatchOperationTest(unittest.TestCase):
    """Whole-batch acknowledgement: a tick either leaves the spool together or stays together."""

    def test_effective_pragmas_report_the_journal_mode_the_database_actually_accepted(self):
        # WAL does not exist for an in-memory database. Logging WAL for a spool that never got it
        # would send an operator to the wrong database entirely.
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            memory_spool = AuditSpool(":memory:")
            try:
                self.assertEqual("wal", spool.effective_pragmas["journal_mode"])
                self.assertEqual(5000, spool.effective_pragmas["busy_timeout"])
                self.assertEqual(4 * 1024 * 1024, spool.effective_pragmas["journal_size_limit"])
                self.assertEqual("memory", memory_spool.effective_pragmas["journal_mode"])
            finally:
                spool.close()
                memory_spool.close()

    def test_acknowledge_many_removes_a_whole_batch_and_reports_the_count(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            try:
                ids = [
                    spool.enqueue(observation(destination_address=f"198.51.100.{index}"), BASE_TIME).item_id
                    for index in range(1, 6)
                ]
                self.assertEqual(5, spool.stats().records)

                self.assertEqual(5, spool.acknowledge_many(ids))

                self.assertEqual(0, spool.stats().records)
                self.assertEqual(0, spool.acknowledge_many([]))
            finally:
                spool.close()

    def test_acknowledge_many_chunks_id_lists_larger_than_the_chunk_size(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db", max_records=3000)
            try:
                total = SPOOL_CHUNK_SIZE + 7
                ids = [
                    spool.enqueue(
                        observation(destination_address=f"198.51.{index // 256}.{index % 256}"), BASE_TIME
                    ).item_id
                    for index in range(total)
                ]

                self.assertEqual(total, spool.acknowledge_many(ids))

                self.assertEqual(0, spool.stats().records)
            finally:
                spool.close()

    def test_acknowledge_many_ignores_ids_that_already_left_the_spool(self):
        # Eviction can drop an item between reading it and acknowledging it. Deleting what is left
        # and reporting the smaller count keeps the caller from reading the tick as a write failure.
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            try:
                kept = spool.enqueue(observation(destination_address="198.51.100.1"), BASE_TIME).item_id

                self.assertEqual(1, spool.acknowledge_many([kept, 999_999]))

                self.assertEqual(0, spool.stats().records)
            finally:
                spool.close()

    def test_retry_many_reschedules_the_batch_and_counts_the_attempt(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            try:
                ids = [
                    spool.enqueue(observation(destination_address=f"198.51.100.{index}"), BASE_TIME).item_id
                    for index in range(1, 4)
                ]
                retry_time = BASE_TIME + timedelta(seconds=10)

                self.assertEqual(3, spool.retry_many(ids, retry_time))

                self.assertEqual([], spool.due_items(BASE_TIME + timedelta(seconds=9)))
                self.assertEqual([1, 1, 1], [item.attempts for item in spool.due_items(retry_time)])
                self.assertEqual(0, spool.retry_many([], retry_time))
            finally:
                spool.close()


class CollectorBatchFlushTest(unittest.TestCase):
    """The writer-many path: one transaction per tick, acknowledged as a unit."""

    def test_batch_writer_receives_the_whole_due_batch_and_acknowledges_it(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            try:
                for index in range(1, 6):
                    spool.enqueue(observation(destination_address=f"198.51.100.{index}"), BASE_TIME)
                received = []
                collector = AuditCollector(
                    audit_config(), spool, lambda _item: None,
                    writer_many=received.extend, now=BASE_TIME,
                )

                self.assertEqual(5, collector.flush(BASE_TIME))

                self.assertEqual(5, len(received))
                self.assertEqual(0, spool.stats().records)
                self.assertEqual(0, collector.write_failures)
                self.assertEqual(HealthStatus.HEALTHY, collector.status)
            finally:
                spool.close()

    def test_a_failed_batch_is_rescheduled_whole_without_acknowledging_any_of_it(self):
        # The service rolls a batch back as a unit, so the spool has to keep all of it. Acknowledging
        # the rows that "were already sent" would lose them for good on the next replay.
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            try:
                for index in range(1, 4):
                    spool.enqueue(observation(destination_address=f"198.51.100.{index}"), BASE_TIME)
                attempts = []

                def failing_writer_many(batch):
                    attempts.append(len(batch))
                    raise RuntimeError("database unavailable")

                collector = AuditCollector(
                    audit_config(), spool, lambda _item: None,
                    writer_many=failing_writer_many, retry_delay=timedelta(seconds=1), now=BASE_TIME,
                )

                self.assertEqual(0, collector.flush(BASE_TIME + timedelta(seconds=5)))

                self.assertEqual([3], attempts)
                self.assertEqual(1, collector.write_failures)
                self.assertEqual(3, spool.stats().records)
                self.assertEqual(HealthStatus.DEGRADED, collector.status)
                self.assertEqual([], spool.due_items(BASE_TIME + timedelta(seconds=5)))
                self.assertEqual(3, len(spool.due_items(BASE_TIME + timedelta(seconds=6))))
            finally:
                spool.close()

    def test_an_empty_spool_never_reaches_the_writer(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            try:
                def exploding(batch):
                    raise AssertionError("an empty tick must not call the writer")

                collector = AuditCollector(
                    audit_config(), spool, lambda _item: None, writer_many=exploding, now=BASE_TIME,
                )

                self.assertEqual(0, collector.flush(BASE_TIME))
            finally:
                spool.close()

    def test_a_good_writer_leaves_the_collector_without_a_write_failure(self):
        # The one-row-per-transaction path stays as the fallback, so it needs the same outcome.
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            try:
                for index in range(1, 4):
                    spool.enqueue(observation(destination_address=f"198.51.100.{index}"), BASE_TIME)
                received = []
                collector = AuditCollector(
                    audit_config(), spool, received.append, now=BASE_TIME,
                )

                self.assertEqual(3, collector.flush(BASE_TIME))

                self.assertEqual(3, len(received))
                self.assertEqual(0, collector.write_failures)
                self.assertEqual(HealthStatus.HEALTHY, collector.status)
            finally:
                spool.close()

    def test_the_batch_is_written_through_the_service_in_a_single_call(self):
        received = []

        class WorkingService:
            def record_observations(self, batch):
                received.append(list(batch))

        with mock.patch("network_audit.service.NetworkAuditService", return_value=WorkingService()):
            _AuditServiceWriter().write_many([observation(), observation(destination_address="198.51.100.9")])

        self.assertEqual(1, len(received))
        self.assertEqual(2, len(received[0]))

    def test_the_service_writer_drops_a_broken_handle_on_a_batch_failure_too(self):
        from network_audit.service import NetworkAuditServiceError

        class FailingService:
            def record_observations(self, batch):
                raise NetworkAuditServiceError("audit database is unavailable")

        with mock.patch("network_audit.service.NetworkAuditService", return_value=FailingService()) as service:
            writer = _AuditServiceWriter()
            with self.assertRaises(NetworkAuditServiceError):
                writer.write_many([observation()])

        self.assertIsNone(writer._service)
        self.assertEqual(1, service.call_count)


class CollectorEpisodeClockTest(unittest.TestCase):
    """How long the collector has been unhealthy - the only thing a debounce can act on."""

    def failing_collector(self, spool):
        return AuditCollector(
            audit_config(), spool, lambda _item: None,
            writer_many=lambda batch: (_ for _ in ()).throw(RuntimeError("database unavailable")),
            retry_delay=timedelta(seconds=1), now=BASE_TIME,
        )

    def test_the_episode_clock_stamps_the_first_bad_tick_and_never_moves_it(self):
        # Re-stamping every tick would make a fault that has run for an hour look five seconds old,
        # and the alert rule that waits for an episode to outlast a blip could never fire.
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            try:
                collector = self.failing_collector(spool)
                spool.enqueue(observation(), BASE_TIME)

                collector.flush(BASE_TIME + timedelta(seconds=5))
                collector.flush(BASE_TIME + timedelta(seconds=30))

                self.assertEqual(BASE_TIME + timedelta(seconds=5), collector.degraded_since_at)
                self.assertEqual(2, collector.write_failures)
                self.assertEqual(
                    BASE_TIME + timedelta(seconds=5), collector.health_snapshot().degraded_since_at
                )
            finally:
                spool.close()

    def test_the_episode_clock_clears_only_once_the_backlog_is_actually_gone(self):
        # A partial drain must not reset the clock: under real overload every tick persists rows, so
        # "some rows made it" would keep the collector flipping healthy/degraded and silence a fault
        # that is still dropping events.
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            try:
                for index in range(1, 6):
                    spool.enqueue(observation(destination_address=f"198.51.100.{index}"), BASE_TIME)
                collector = AuditCollector(
                    audit_config(), spool, lambda _item: None,
                    writer_many=lambda batch: None, now=BASE_TIME,
                )
                collector.mark_degraded(BACKPRESSURE_ERROR, now=BASE_TIME)

                self.assertEqual(2, collector.flush(BASE_TIME + timedelta(seconds=5), limit=2))
                self.assertEqual(BASE_TIME, collector.degraded_since_at)
                self.assertEqual(HealthStatus.DEGRADED, collector.status)

                self.assertEqual(3, collector.flush(BASE_TIME + timedelta(seconds=10)))
                self.assertIsNone(collector.degraded_since_at)
                self.assertEqual(HealthStatus.HEALTHY, collector.status)
            finally:
                spool.close()

    def test_backpressure_counts_drops_and_names_the_real_cause(self):
        # "collector failed" for a full intake queue sent operators hunting a crash that never
        # happened; the snapshot has to say which of the two it is.
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            try:
                collector = AuditCollector(audit_config(), spool, lambda _item: None, now=BASE_TIME)

                collector.note_backpressure(now=BASE_TIME)
                collector.note_backpressure(now=BASE_TIME + timedelta(seconds=1))

                snapshot = collector.health_snapshot()
                self.assertEqual(2, snapshot.backpressure_events)
                self.assertEqual(BACKPRESSURE_ERROR, snapshot.last_error)
                self.assertEqual(HealthStatus.DEGRADED, snapshot.status)
                self.assertEqual(BASE_TIME, snapshot.degraded_since_at)
                self.assertEqual(0, snapshot.write_failures)
            finally:
                spool.close()

    def test_the_episode_clock_survives_the_snapshot_file(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            spool = AuditSpool(pathlib.Path(temporary_directory) / "spool.db")
            health_path = pathlib.Path(temporary_directory) / "health.json"
            try:
                collector = AuditCollector(
                    audit_config(), spool, lambda _item: None, health_path=health_path, now=BASE_TIME,
                )
                collector.note_backpressure(now=BASE_TIME + timedelta(seconds=3))
                snapshot = collector.write_health()

                self.assertEqual(snapshot, read_health_snapshot(health_path))
                payload = json.loads(health_path.read_text(encoding="utf-8"))
                self.assertEqual(1, payload["backpressure_events"])
                self.assertEqual(
                    (BASE_TIME + timedelta(seconds=3)).isoformat(), payload["degraded_since_at"]
                )
            finally:
                spool.close()

    def test_a_snapshot_from_the_previous_collector_still_reads(self):
        # The collector and the alert runner are deployed separately, so a reader that rejects
        # yesterday's payload would raise a collector_health alert on every poll during a rollout.
        legacy = HealthSnapshot(HealthStatus.DEGRADED, BASE_TIME, last_error=BACKPRESSURE_ERROR).to_payload()
        del legacy["degraded_since_at"]
        del legacy["backpressure_events"]

        parsed = HealthSnapshot.from_payload(legacy)

        self.assertIsNone(parsed.degraded_since_at)
        self.assertEqual(0, parsed.backpressure_events)
        self.assertEqual(BACKPRESSURE_ERROR, parsed.last_error)

    def test_backpressure_events_must_be_a_zero_or_greater_integer(self):
        for invalid in (-1, "3", True, None):
            with self.subTest(backpressure_events=invalid):
                with self.assertRaises(AuditValidationError):
                    HealthSnapshot(HealthStatus.HEALTHY, BASE_TIME, backpressure_events=invalid)

if __name__ == "__main__":
    unittest.main()
