<script setup>
import {computed, onMounted, onUnmounted, reactive, ref, watch} from "vue";
import {useRoute, useRouter} from "vue-router";
import {fetchGet, fetchPost} from "@/utilities/fetch.js";
import LocaleText from "@/components/text/localeText.vue";
import {GetLocale} from "@/utilities/locale.js";

const DEFAULT_PAGE_SIZE = 25;
const pageSizeOptions = [25, 50, 100];
const MAX_RANGE_DAYS = 31;
const route = useRoute();
const router = useRouter();
const auditTabs = [
	{key: "summary", label: "Summary", icon: "bi-bar-chart-fill"},
	{key: "records", label: "Audit records", icon: "bi-table"},
	{key: "alerts", label: "Alert settings", icon: "bi-envelope-exclamation-fill"},
];

const toLocalDateTimeValue = (date) => {
	const offsetDate = new Date(date.getTime() - (date.getTimezoneOffset() * 60_000));
	return offsetDate.toISOString().slice(0, 16);
};

const defaultEnd = new Date();
const defaultStart = new Date(defaultEnd.getTime() - (24 * 60 * 60 * 1000));
const filters = reactive({
	start_time: toLocalDateTimeValue(defaultStart),
	end_time: toLocalDateTimeValue(defaultEnd),
	configuration_name: "",
	peer_name: "",
	peer_public_key: "",
	tunnel_address: "",
	destination: "",
	protocol: "",
	destination_port: "",
	decision: "",
	destination_in_tunnel: "all",
	destination_in_policy: "all",
});

const records = ref([]);
const summary = ref(null);
const pageSize = ref(DEFAULT_PAGE_SIZE);
const pagination = ref({page: 1, page_size: DEFAULT_PAGE_SIZE, total: 0, total_capped: false});
const health = ref(null);
const alertStatus = ref(null);
const queryError = ref("");
const healthError = ref("");
const alertError = ref("");
const alertMessage = ref("");
const loadingAudit = ref(false);
const loadingHealth = ref(false);
const loadingAlerts = ref(false);
const savingAlerts = ref(false);
const testingAlerts = ref(false);
const collectorLogsOpen = ref(false);
const collectorLogsLoading = ref(false);
const collectorLogs = ref([]);
const collectorLogsAvailable = ref(true);
const collectorLogsMessage = ref("");
const collectorLogsService = "wgd-network-audit-collector.service";
let collectorLogsRequestId = 0;

const alertConfig = reactive({
	alerts_enabled: false,
	audit_alert_recipient: "",
	denied_threshold: 10,
	scan_threshold: 20,
	cooldown_minutes: 30,
	alert_tested_at: null,
	verified: false,
	smtp_ready: false,
});

const decisionLabels = {
	forward_observed: "Forwarding observed",
	policy_allowed: "Policy allowed",
	policy_denied: "Policy denied",
};

const decisionDescriptions = {
	forward_observed: "Gateway observed a forwarded flow without a policy verdict.",
	policy_allowed: "Gateway policy allowed the forwarded flow.",
	policy_denied: "Gateway policy denied the forwarded flow.",
};
const protocols = ["tcp", "udp", "icmp"];
const decisions = Object.keys(decisionLabels);

const showAdvancedFilters = ref(false);
const quickSearch = ref("");
let quickSearchField = "";
watch(quickSearch, (value) => {
	if (quickSearchField) filters[quickSearchField] = "";
	quickSearchField = "";
	const term = value.trim();
	if (!term) return;
	if (/^\d+$/.test(term)) quickSearchField = "destination_port";
	else if (/[.:/]/.test(term)) quickSearchField = "destination";
	else quickSearchField = "peer_name";
	filters[quickSearchField] = term;
});
const rangePreset = computed(() => {
	const start = new Date(filters.start_time);
	const end = new Date(filters.end_time);
	if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) return "custom";
	const hours = (end.getTime() - start.getTime()) / 3600000;
	if (Math.abs(hours - 24) < 0.25) return "24h";
	if (Math.abs(hours - 24 * 7) < 1) return "7d";
	return "custom";
});
const applyRangePreset = async (preset) => {
	const end = new Date();
	const start = new Date(end.getTime() - (preset === "7d" ? 7 : 1) * 24 * 3600 * 1000);
	filters.start_time = toLocalDateTimeValue(start);
	filters.end_time = toLocalDateTimeValue(end);
	await loadAudit(1);
};
const resetAuditFilters = async () => {
	const end = new Date();
	const start = new Date(end.getTime() - 24 * 3600 * 1000);
	quickSearch.value = "";
	filters.start_time = toLocalDateTimeValue(start);
	filters.end_time = toLocalDateTimeValue(end);
	filters.configuration_name = "";
	filters.peer_name = "";
	filters.peer_public_key = "";
	filters.tunnel_address = "";
	filters.destination = "";
	filters.protocol = "";
	filters.destination_port = "";
	filters.decision = "";
	filters.destination_in_tunnel = "all";
	filters.destination_in_policy = "all";
	await loadAudit(1);
};

const activeTab = computed(() => auditTabs.some((tab) => tab.key === route.query.tab) ? route.query.tab : "summary");
const summaryRangeLabel = computed(() => `${formatTimeMinute(filters.start_time)} ~ ${formatTimeMinute(filters.end_time)}`);
const selectTab = (tab) => {
	if (tab === activeTab.value) return;
	router.replace({query: {...route.query, tab: tab === "summary" ? undefined : tab}});
};

const pick = (source, ...keys) => {
	if (!source) return undefined;
	for (const key of keys){
		if (source[key] !== undefined && source[key] !== null) return source[key];
	}
	return undefined;
};

const asBoolean = (value) => value === true || value === "true" || value === 1 || value === "1";

const asIsoTime = (value) => {
	if (!value) return "";
	const date = new Date(value);
	return Number.isNaN(date.getTime()) ? value : date.toISOString();
};

const queryPayload = (page = pagination.value.page) => {
	const payload = {
		start_time: asIsoTime(filters.start_time),
		end_time: asIsoTime(filters.end_time),
		page,
		page_size: pageSize.value,
	};
	for (const field of ["configuration_name", "peer_name", "peer_public_key", "tunnel_address", "destination", "protocol", "decision"]){
		if (filters[field].trim()) payload[field] = filters[field].trim();
	}
	if (filters.destination_in_tunnel !== "all") payload.destination_in_tunnel = filters.destination_in_tunnel;
	if (filters.destination_in_policy !== "all") payload.destination_in_policy = filters.destination_in_policy;
	if (filters.destination_port !== "") payload.destination_port = Number(filters.destination_port);
	return payload;
};

const summaryPayload = (payload) => {
	const {page, page_size, ...summaryFilters} = payload;
	return summaryFilters;
};

const localValidationError = () => {
	if (!filters.start_time || !filters.end_time) return GetLocale("Start and end times are required.");
	const start = new Date(filters.start_time);
	const end = new Date(filters.end_time);
	if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) return GetLocale("Enter valid dates and times.");
	if (start > end) return GetLocale("Start time must be before end time.");
	if (end.getTime() - start.getTime() > MAX_RANGE_DAYS * 24 * 60 * 60 * 1000) return GetLocale("Time range cannot exceed 31 days.");
	if (filters.destination_port !== "" && (!Number.isInteger(Number(filters.destination_port)) || Number(filters.destination_port) < 1 || Number(filters.destination_port) > 65535)){
		return GetLocale("Enter a port from 1 to 65535.");
	}
	return "";
};

const loadAudit = async (page = 1) => {
	const validationError = localValidationError();
	if (validationError){
		queryError.value = validationError;
		return;
	}
	loadingAudit.value = true;
	queryError.value = "";
	const payload = queryPayload(page);
	await Promise.all([
		fetchPost("/api/networkAudit/query", payload, (res) => {
			if (res.status){
				records.value = res.data?.records || [];
				pagination.value = {...pagination.value, ...(res.data?.pagination || {}), page};
			}else{
				queryError.value = res.message || GetLocale("Unable to load audit records.");
			}
		}),
		fetchGet("/api/networkAudit/summary", summaryPayload(payload), (res) => {
			if (res.status){
				summary.value = res.data || null;
			}else{
				queryError.value = res.message || GetLocale("Unable to load audit summary.");
			}
		}),
	]);
	loadingAudit.value = false;
};

const normalizeAlertConfig = (data) => ({
	alerts_enabled: asBoolean(pick(data, "alerts_enabled", "enabled")),
	audit_alert_recipient: pick(data, "audit_alert_recipient", "recipient") || "",
	denied_threshold: Number(pick(data, "denied_threshold") || 10),
	scan_threshold: Number(pick(data, "scan_threshold") || 20),
	cooldown_minutes: Number(pick(data, "cooldown_minutes") || 30),
	alert_tested_at: pick(data?.test, "tested_at") || pick(data, "alert_tested_at", "tested_at") || null,
	verified: asBoolean(data?.test?.ready_to_enable),
	smtp_ready: asBoolean(pick(data?.test, "smtp_ready") || pick(data, "smtp_ready", "email_ready")),
});

const mergeAlertConfig = (data) => Object.assign(alertConfig, normalizeAlertConfig(data));

const loadHealth = async () => {
	loadingHealth.value = true;
	healthError.value = "";
	await fetchGet("/api/networkAudit/health", {}, (res) => {
		if (res.status){
			health.value = res.data || {};
		}else{
			health.value = res.data || null;
			healthError.value = res.message || GetLocale("Collector health information is unavailable.");
		}
		loadingHealth.value = false;
	});
};

const loadCollectorLogs = async () => {
	const requestId = ++collectorLogsRequestId;
	collectorLogsLoading.value = true;
	collectorLogsAvailable.value = true;
	collectorLogsMessage.value = "";
	collectorLogs.value = [];
	await fetchGet("/api/networkAudit/collector/logs", {}, (res) => {
		if (requestId !== collectorLogsRequestId) return;
		if (res.status){
			const data = res.data || {};
			collectorLogs.value = Array.isArray(data.lines) ? data.lines : [];
			collectorLogsAvailable.value = data.available !== false;
			collectorLogsMessage.value = data.message || "";
		}else{
			collectorLogsAvailable.value = false;
			collectorLogsMessage.value = res.message || GetLocale("Collector logs could not be loaded.");
		}
		collectorLogsLoading.value = false;
	});
};

const openCollectorLogs = async () => {
	collectorLogsOpen.value = true;
	await loadCollectorLogs();
};

const closeCollectorLogs = () => {
	collectorLogsOpen.value = false;
	collectorLogsRequestId += 1;
	collectorLogsLoading.value = false;
};

const onCollectorLogsKeydown = (event) => {
	if (event.key === "Escape" && collectorLogsOpen.value) closeCollectorLogs();
};

const loadAlerts = async () => {
	loadingAlerts.value = true;
	alertError.value = "";
	await Promise.all([
		fetchGet("/api/networkAudit/alerts/config", {}, (res) => {
			if (res.status){
				mergeAlertConfig(res.data || {});
			}else{
				alertError.value = res.message || GetLocale("Unable to load alert settings.");
			}
		}),
		fetchGet("/api/networkAudit/alerts/status", {}, (res) => {
			if (res.status){
				alertStatus.value = res.data || {};
			}else{
				alertError.value = res.message || GetLocale("Unable to load alert status.");
			}
		}),
	]);
	loadingAlerts.value = false;
};

const refreshAll = async () => {
	await Promise.all([loadAudit(1), loadHealth(), loadAlerts()]);
};

const saveAlerts = async () => {
	alertError.value = "";
	alertMessage.value = "";
	if (!alertConfig.audit_alert_recipient.trim()){
		alertError.value = GetLocale("Enter one alert recipient email address.");
		return;
	}
	if (alertConfig.alerts_enabled && !alertConfig.verified){
		alertError.value = GetLocale("Send and complete a test email before enabling alerts.");
		return;
	}
	savingAlerts.value = true;
	await fetchPost("/api/networkAudit/alerts/config", {
		alerts_enabled: alertConfig.alerts_enabled,
		audit_alert_recipient: alertConfig.audit_alert_recipient.trim(),
		denied_threshold: Number(alertConfig.denied_threshold),
		scan_threshold: Number(alertConfig.scan_threshold),
		cooldown_minutes: Number(alertConfig.cooldown_minutes),
	}, async (res) => {
		if (res.status){
			mergeAlertConfig(res.data || {});
			alertMessage.value = GetLocale("Alert settings saved.");
			await loadAlerts();
		}else{
			alertError.value = res.message || GetLocale("Unable to save alert settings.");
		}
		savingAlerts.value = false;
	});
};

const sendAlertTest = async () => {
	alertError.value = "";
	alertMessage.value = "";
	if (!alertConfig.audit_alert_recipient.trim()){
		alertError.value = GetLocale("Enter one alert recipient email address.");
		return;
	}
	testingAlerts.value = true;
	await fetchPost("/api/networkAudit/alerts/test", {
		audit_alert_recipient: alertConfig.audit_alert_recipient.trim(),
	}, async (res) => {
		if (res.status){
			mergeAlertConfig(res.data || {});
			alertMessage.value = GetLocale("Test email sent. This recipient can now enable alerts.");
			await loadAlerts();
		}else{
			alertError.value = res.message || GetLocale("Test email could not be sent. Check SMTP settings and the recipient address.");
		}
		testingAlerts.value = false;
	});
};

const changePageSize = async (event) => {
	const value = Number(event.target.value);
	if (!pageSizeOptions.includes(value) || value === pageSize.value) return;
	pageSize.value = value;
	await loadAudit(1);
};
const totalPages = computed(() => Math.max(1, Math.ceil((pagination.value.total || 0) / pageSize.value)));
const pageNumbers = computed(() => {
	const total = totalPages.value;
	const current = pagination.value.page;
	const size = Math.min(5, total);
	let start = Math.max(1, current - Math.floor(size / 2));
	const end = Math.min(total, start + size - 1);
	start = Math.max(1, end - size + 1);
	const numbers = [];
	for (let index = start; index <= end; index += 1) numbers.push(index);
	return numbers;
});
const canGoPrevious = computed(() => pagination.value.page > 1 && !loadingAudit.value);
const canGoNext = computed(() => pagination.value.page < totalPages.value && !loadingAudit.value);
const healthStatus = computed(() => pick(health.value, "state", "status", "health_status") || "unknown");
const healthClass = computed(() => ({healthy: "text-bg-success", degraded: "text-bg-warning", failed: "text-bg-danger", stale: "text-bg-warning", missing: "text-bg-danger", error: "text-bg-danger"}[healthStatus.value] || "text-bg-secondary"));
const healthLabel = computed(() => GetLocale(healthStatus.value));
const healthPillLabel = computed(() => {
	if (healthStatus.value === "healthy") return healthLabel.value;
	return `${GetLocale("Collector")}${healthLabel.value}`;
});
const healthDetail = computed(() => {
	if (!health.value || healthStatus.value === "healthy") return "";
	if (healthStatus.value === "degraded" && activeTab.value === "records") return "Data may be incomplete";
	return "Needs attention";
});
const alertReady = computed(() => alertConfig.smtp_ready && Boolean(alertConfig.audit_alert_recipient) && alertConfig.verified);
const decisionLabel = (decision) => GetLocale(decisionLabels[decision] || decision || "Unknown");
const decisionClass = (decision) => ({policy_allowed: "text-bg-success", policy_denied: "text-bg-danger", forward_observed: "text-bg-secondary"}[decision] || "text-bg-secondary");
const asTriState = (value) => {
	if (value === true || value === "true" || value === 1 || value === "1") return true;
	if (value === false || value === "false" || value === 0 || value === "0") return false;
	return undefined;
};
const tunnelScopeLabel = (value) => {
	const state = asTriState(value);
	if (state === true) return GetLocale("In tunnel");
	if (state === false) return GetLocale("Outside tunnel");
	return "";
};
const policyMatchLabel = (value) => {
	const state = asTriState(value);
	if (state === true) return GetLocale("Policy matched");
	if (state === false) return GetLocale("Policy not matched");
	return "";
};
const destinationMeta = (record) => {
	const protocol = String(record.protocol || "").toUpperCase();
	const port = record.destination_port;
	const hasPort = port !== null && port !== undefined && port !== "";
	const protocolPort = hasPort ? `${protocol} ${portLabel(record)}` : (protocol || String(portLabel(record)));
	return [
		protocolPort,
		tunnelScopeLabel(record.destination_in_tunnel),
		policyMatchLabel(record.destination_in_policy),
	].filter(Boolean).join(" · ");
};
const pad2 = (value) => String(value).padStart(2, "0");
const formatTime = (value) => {
	if (!value || value === "-") return "-";
	const date = new Date(value);
	return Number.isNaN(date.getTime()) ? value : `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())} ${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}`;
};
const formatTimeMinute = (value) => {
	if (!value || value === "-") return "-";
	const date = new Date(value);
	return Number.isNaN(date.getTime()) ? value : `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())} ${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
};
const formatUtcTime = (value) => {
	if (!value || value === "-") return "-";
	const date = new Date(value);
	return Number.isNaN(date.getTime()) ? value : `${date.getUTCFullYear()}-${pad2(date.getUTCMonth() + 1)}-${pad2(date.getUTCDate())} ${pad2(date.getUTCHours())}:${pad2(date.getUTCMinutes())}:${pad2(date.getUTCSeconds())} UTC`;
};
const formatUtcClock = (value) => {
	if (!value || value === "-") return "-";
	const date = new Date(value);
	return Number.isNaN(date.getTime()) ? value : `${pad2(date.getUTCHours())}:${pad2(date.getUTCMinutes())}`;
};
const formatClock = (value) => {
	if (!value || value === "-") return "-";
	const date = new Date(value);
	return Number.isNaN(date.getTime()) ? value : `${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}`;
};
const formatBytes = (value) => {
	const bytes = Number(value || 0);
	if (!Number.isFinite(bytes)) return "-";
	const units = ["B", "KB", "MB", "GB", "TB"];
	let amount = bytes;
	let unit = 0;
	while (amount >= 1024 && unit < units.length - 1){ amount /= 1024; unit += 1; }
	return `${amount.toFixed(unit ? 1 : 0)} ${units[unit]}`;
};
const portLabel = (record) => record.destination_port === null || record.destination_port === undefined ? GetLocale("No ports for ICMP") : record.destination_port;
const healthValue = (...keys) => pick(health.value?.snapshot, ...keys) ?? pick(health.value, ...keys) ?? "-";
const alertValue = (...keys) => pick(alertStatus.value?.latest_delivery, ...keys)
	?? pick(alertStatus.value?.latest_run, ...keys)
	?? pick(alertStatus.value, ...keys)
	?? "-";

onMounted(() => {
	window.addEventListener("keydown", onCollectorLogsKeydown);
	refreshAll();
});
onUnmounted(() => {
	window.removeEventListener("keydown", onCollectorLogsKeydown);
});
</script>

<template>
	<div class="container-fluid network-audit pb-4 text-body">
		<div class="d-flex flex-column flex-xl-row align-items-xl-center gap-3 mb-4">
			<div>
				<h2 class="mb-1"><i class="bi bi-activity me-2"></i><LocaleText t="Network access audit" /></h2>
				<p class="text-muted mb-0"><LocaleText t="Review WireGuard forwarding metadata and audit alert readiness." /></p>
			</div>
			<div class="ms-xl-auto d-flex align-items-center gap-2 flex-wrap">
				<span v-if="health" class="audit-health-pill" :class="'health-' + healthStatus" :title="GetLocale('Collector health')">
					<i class="bi bi-activity"></i>{{ healthPillLabel }}<template v-if="healthDetail"> · {{ GetLocale(healthDetail) }}</template>
				</span>
				<button class="btn btn-outline-secondary" type="button" :disabled="loadingAudit || loadingHealth || loadingAlerts" :title="GetLocale('Refresh')" @click="refreshAll">
					<i :class="['bi bi-arrow-clockwise', {spin: loadingAudit || loadingHealth || loadingAlerts}]"></i>
					<span class="ms-2"><LocaleText t="Refresh" /></span>
				</button>
			</div>
		</div>

		<div class="alert alert-info d-flex gap-2 align-items-start" role="note">
			<i class="bi bi-info-circle-fill mt-1"></i>
			<span><LocaleText t="Audit decisions describe gateway observation or policy verdicts. They do not confirm that a remote application service succeeded." /></span>
		</div>

		<div class="card shadow-sm mb-3 audit-tabs">
			<div class="card-body p-2">
				<div class="nav nav-pills nav-fill gap-2" role="tablist" aria-label="Network audit sections">
					<button v-for="tab in auditTabs" :key="tab.key" class="nav-link d-flex align-items-center justify-content-center gap-2" :class="{active: activeTab === tab.key}" type="button" role="tab" :aria-selected="activeTab === tab.key" @click="selectTab(tab.key)">
						<i :class="['bi', tab.icon]"></i><LocaleText :t="tab.label" />
					</button>
				</div>
			</div>
		</div>

		<template v-if="activeTab === 'summary'">
		<div class="d-flex flex-wrap align-items-center gap-2 mb-3">
			<div class="d-flex align-items-center gap-1">
				<button type="button" class="range-pill" :class="{active: rangePreset === '24h'}" @click="applyRangePreset('24h')"><LocaleText t="Last 24 hours" /></button>
				<button type="button" class="range-pill" :class="{active: rangePreset === '7d'}" @click="applyRangePreset('7d')"><LocaleText t="Last 7 days" /></button>
				<span class="range-pill" :class="{active: rangePreset === 'custom'}"><LocaleText t="Custom" /></span>
			</div>
			<span class="small text-muted ms-auto">{{ summaryRangeLabel }}</span>
		</div>
		<div v-if="summary" class="row g-3 mb-3">
			<div class="col-6 col-md-3">
				<div class="card shadow-sm h-100 summary-card"><div class="card-body">
					<small class="text-muted d-block"><LocaleText t="Activity windows" /></small>
					<strong class="summary-value">{{ summary.window_count || 0 }}</strong>
					<span class="d-block small text-muted text-truncate" :title="formatUtcTime(summary.latest_window_started_at)"><LocaleText t="Latest window" /> {{ formatUtcClock(summary.latest_window_started_at) }} UTC</span>
				</div></div>
			</div>
			<div class="col-6 col-md-3">
				<div class="card shadow-sm h-100 summary-card"><div class="card-body">
					<small class="text-muted d-block"><LocaleText t="Connections" /></small>
					<strong class="summary-value">{{ summary.connection_count || 0 }}</strong>
					<span class="d-block small text-muted text-truncate"><LocaleText t="Each connection is counted once across windows." /></span>
				</div></div>
			</div>
			<div class="col-6 col-md-3">
				<div class="card shadow-sm h-100 summary-card"><div class="card-body">
					<small class="text-muted d-block"><LocaleText t="From Peer" /></small>
					<strong class="summary-value">{{ formatBytes(summary.bytes_from_peer) }}</strong>
					<span v-if="!(Number(summary.bytes_from_peer) > 0)" class="d-block small text-muted"><LocaleText t="No metering data in this range." /></span>
				</div></div>
			</div>
			<div class="col-6 col-md-3">
				<div class="card shadow-sm h-100 summary-card"><div class="card-body">
					<small class="text-muted d-block"><LocaleText t="To Peer" /></small>
					<strong class="summary-value">{{ formatBytes(summary.bytes_to_peer) }}</strong>
					<span v-if="!(Number(summary.bytes_to_peer) > 0)" class="d-block small text-muted"><LocaleText t="No metering data in this range." /></span>
				</div></div>
			</div>
		</div>
		<div v-else class="card shadow-sm mb-3"><div class="card-body text-muted"><LocaleText t="No summary is available for the selected range." /></div></div>
		<div class="card shadow-sm mb-3">
			<div class="card-header d-flex align-items-center gap-2 flex-wrap">
				<i class="bi bi-heart-pulse-fill"></i><strong><LocaleText t="Collector health" /></strong>
				<span v-if="health" class="badge ms-1" :class="healthClass">{{ healthLabel }}</span>
				<small class="text-muted"><LocaleText t="Read-only collector status" /></small>
				<button type="button" class="btn btn-link btn-sm p-0 ms-auto text-decoration-none" @click="openCollectorLogs"><LocaleText t="View collector logs" /> →</button>
			</div>
			<div class="card-body" v-if="health">
				<div class="audit-health-grid">
					<div><span class="audit-health-label"><LocaleText t="Last heartbeat" /></span><span class="audit-health-value">{{ formatTime(healthValue('observed_at', 'last_heartbeat_at', 'updated_at')) }}</span></div>
					<div><span class="audit-health-label"><LocaleText t="Last persisted" /></span><span class="audit-health-value">{{ formatTime(healthValue('last_persisted_at', 'last_write_at')) }}</span></div>
					<div><span class="audit-health-label"><LocaleText t="Spool usage" /></span><span class="audit-health-value">{{ healthValue('spool_records') }} <LocaleText t="records" /> / {{ formatBytes(healthValue('spool_bytes')) }}</span></div>
					<div><span class="audit-health-label"><LocaleText t="Dropped records" /></span><span class="audit-health-value">{{ healthValue('dropped_records', 'spool_dropped_records') }}</span></div>
					<div><span class="audit-health-label"><LocaleText t="Write failures" /></span><span class="audit-health-value">{{ healthValue('write_failures') }}</span></div>
					<div><span class="audit-health-label"><LocaleText t="Configuration sync" /></span><span class="audit-health-value">{{ healthValue('config_sync_status') }}</span></div>
				</div>
				<p class="alert alert-warning small mb-0 mt-3" v-if="healthValue('last_error') !== '-'"><strong><LocaleText t="Collector action needed:" /></strong> {{ healthValue('last_error') }}</p>
			</div>
			<div class="card-body" v-else>
				<p class="alert alert-warning mb-0"><LocaleText t="Collector health information is unavailable. Verify that the collector service is running and can write its health snapshot." /></p>
			</div>
		</div>
		</template>

		<div class="card shadow-sm mb-3" v-show="activeTab === 'records'">
			<div class="card-header d-flex align-items-center gap-2"><i class="bi bi-funnel-fill"></i><strong><LocaleText t="Audit filters" /></strong></div>
			<form class="card-body" @submit.prevent="loadAudit(1)">
				<div class="d-flex flex-wrap align-items-end gap-2 audit-filter-top">
					<div class="d-flex align-items-center gap-1">
						<button type="button" class="range-pill" :class="{active: rangePreset === '24h'}" @click="applyRangePreset('24h')"><LocaleText t="Last 24 hours" /></button>
						<button type="button" class="range-pill" :class="{active: rangePreset === '7d'}" @click="applyRangePreset('7d')"><LocaleText t="Last 7 days" /></button>
						<span class="range-pill" :class="{active: rangePreset === 'custom'}"><LocaleText t="Custom" /></span>
					</div>
					<div class="audit-datetime">
						<label class="form-label small mb-1" for="auditStart"><LocaleText t="Start time" /></label>
						<input id="auditStart" v-model="filters.start_time" class="form-control form-control-sm" type="datetime-local" required>
					</div>
					<div class="audit-datetime">
						<label class="form-label small mb-1" for="auditEnd"><LocaleText t="End time" /></label>
						<input id="auditEnd" v-model="filters.end_time" class="form-control form-control-sm" type="datetime-local" required>
					</div>
					<div class="audit-filter-field audit-filter-search">
						<label class="form-label small mb-1" for="auditQuickSearch"><LocaleText t="Quick search" /></label>
						<input id="auditQuickSearch" v-model="quickSearch" class="form-control form-control-sm" type="search" :placeholder="GetLocale('Search peer name, destination IP, or port')">
					</div>
					<div class="audit-filter-field">
						<label class="form-label small mb-1" for="auditDecision"><LocaleText t="Decision" /></label>
						<select id="auditDecision" v-model="filters.decision" class="form-select form-select-sm"><option value="">&#x2014;</option><option v-for="decision in decisions" :key="decision" :value="decision"><LocaleText :t="decisionLabels[decision]" /></option></select>
					</div>
					<div class="audit-filter-field audit-filter-narrow">
						<label class="form-label small mb-1" for="auditProtocol"><LocaleText t="Protocol" /></label>
						<select id="auditProtocol" v-model="filters.protocol" class="form-select form-select-sm"><option value="">&#x2014;</option><option v-for="protocol in protocols" :key="protocol" :value="protocol">{{ protocol.toUpperCase() }}</option></select>
					</div>
					<div class="ms-auto d-flex flex-wrap gap-2">
						<button type="button" class="btn btn-sm btn-outline-secondary" :aria-expanded="showAdvancedFilters" @click="showAdvancedFilters = !showAdvancedFilters"><LocaleText t="More filters" /> {{ showAdvancedFilters ? '▴' : '▾' }}</button>
						<button type="button" class="btn btn-sm btn-outline-secondary" @click="resetAuditFilters"><LocaleText t="Reset" /></button>
						<button class="btn btn-sm btn-primary" :disabled="loadingAudit" type="submit"><span class="spinner-border spinner-border-sm me-1" v-if="loadingAudit"></span><i class="bi bi-search me-1" v-else></i><LocaleText t="Search audit records" /></button>
					</div>
				</div>
				<div v-show="showAdvancedFilters" class="row g-2 mt-3">
					<div class="col-12 col-md-6 col-xl-3"><label class="form-label small" for="auditConfiguration"><LocaleText t="Configuration" /></label><input id="auditConfiguration" v-model="filters.configuration_name" class="form-control form-control-sm" type="text"></div>
					<div class="col-12 col-md-6 col-xl-3"><label class="form-label small" for="auditPeerName"><LocaleText t="Peer name" /></label><input id="auditPeerName" v-model="filters.peer_name" class="form-control form-control-sm" type="text"></div>
					<div class="col-12 col-md-6 col-xl-3"><label class="form-label small" for="auditPeerKey"><LocaleText t="Peer public key" /></label><input id="auditPeerKey" v-model="filters.peer_public_key" class="form-control form-control-sm" type="text"></div>
					<div class="col-12 col-md-6 col-xl-3"><label class="form-label small" for="auditTunnel"><LocaleText t="Tunnel address" /></label><input id="auditTunnel" v-model="filters.tunnel_address" class="form-control form-control-sm" type="text"></div>
					<div class="col-12 col-md-6 col-xl-3"><label class="form-label small" for="auditDestination"><LocaleText t="Destination IP, CIDR, or partial text" /></label><input id="auditDestination" v-model="filters.destination" class="form-control form-control-sm" type="text"></div>
					<div class="col-6 col-md-3 col-xl-1"><label class="form-label small" for="auditPort"><LocaleText t="Port" /></label><input id="auditPort" v-model="filters.destination_port" class="form-control form-control-sm" type="number" min="1" max="65535"></div>
					<div class="col-12 col-md-6 col-xl-2"><label class="form-label small" for="auditDestinationInTunnel"><LocaleText t="Destination in tunnel network" /></label><select id="auditDestinationInTunnel" v-model="filters.destination_in_tunnel" class="form-select form-select-sm"><option value="all"><LocaleText t="All" /></option><option value="true"><LocaleText t="Yes" /></option><option value="false"><LocaleText t="No" /></option></select></div>
					<div class="col-12 col-md-6 col-xl-2"><label class="form-label small" for="auditDestinationInPolicy"><LocaleText t="Matches policy allowed target" /></label><select id="auditDestinationInPolicy" v-model="filters.destination_in_policy" class="form-select form-select-sm"><option value="all"><LocaleText t="All" /></option><option value="true"><LocaleText t="Yes" /></option><option value="false"><LocaleText t="No" /></option></select></div>
				</div>
				<p v-if="!showAdvancedFilters" class="small text-muted mb-0 mt-2"><LocaleText t="More filters (collapsed): configuration, peer public key, tunnel address, port, destination in tunnel network, and policy target match." /></p>
				<p class="small text-muted mb-0 mt-2"><LocaleText t="Times are converted to UTC for the audit query. The maximum range is 31 days." /></p>
				<p class="alert alert-danger small mb-0 mt-3" v-if="queryError"><strong><LocaleText t="Audit query failed:" /></strong> {{ queryError }}</p>
			</form>
		</div>

		<div class="card shadow-sm mb-3" v-show="activeTab === 'records'">
			<div class="card-header d-flex flex-column flex-md-row align-items-md-center gap-2">
				<div><i class="bi bi-table me-2"></i><strong><LocaleText t="Activity windows" /></strong></div>
				<div class="d-flex flex-wrap align-items-center gap-2 ms-md-auto">
					<small class="text-muted"><LocaleText t="Results are fixed UTC five-minute windows." /> {{ pagination.total }} <LocaleText t="results" /> · {{ GetLocale('Current page') }} {{ pagination.page }} / {{ totalPages }}</small>
					<label class="d-flex align-items-center gap-1 small text-muted mb-0">
						<LocaleText t="Per page" />
						<select class="form-select form-select-sm audit-page-size" :aria-label="GetLocale('Per page')" :value="pageSize" @change="changePageSize">
							<option v-for="size in pageSizeOptions" :key="size" :value="size">{{ size }}</option>
						</select>
						<LocaleText t="items" />
					</label>
				</div>
			</div>
			<div class="table-responsive">
				<table class="table table-hover align-middle mb-0 audit-table">
					<thead><tr>
						<th><LocaleText t="Time (UTC)" /></th>
						<th><LocaleText t="Peer" /></th>
						<th><LocaleText t="Destination / Protocol ports" /></th>
						<th><LocaleText t="Decision" /></th>
						<th><LocaleText t="First seen" /></th>
						<th><LocaleText t="Last seen" /></th>
						<th><LocaleText t="Traffic" /></th>
					</tr></thead>
					<tbody>
						<tr v-for="record in records" :key="[record.window_started_at, record.peer_public_key, record.destination_address, record.protocol, record.destination_port, record.decision].join(':')">
							<td class="text-nowrap" :title="formatUtcTime(record.window_started_at)">{{ formatUtcClock(record.window_started_at) }}</td>
							<td>
								<strong>{{ record.peer_name_snapshot || '-' }}</strong>
								<small class="d-block text-muted audit-ellipsis audit-ellipsis-key" :title="record.peer_public_key">{{ record.peer_public_key }}</small>
								<small class="d-block text-muted">{{ record.configuration_name }} · {{ record.tunnel_address }}</small>
							</td>
							<td>
								<span class="audit-ellipsis audit-ellipsis-dest" :title="record.destination_address">{{ record.destination_address }}</span>
								<div class="small text-muted">{{ destinationMeta(record) }}</div>
							</td>
							<td><span class="badge" :class="decisionClass(record.decision)">{{ decisionLabel(record.decision) }}</span></td>
							<td class="text-nowrap" :title="formatTime(record.first_seen_at)">{{ formatClock(record.first_seen_at) }}</td>
							<td class="text-nowrap" :title="formatTime(record.last_seen_at)">{{ formatClock(record.last_seen_at) }}</td>
							<td class="text-nowrap">{{ record.connection_count ?? 0 }} <LocaleText t="connections" /> · {{ formatBytes(record.bytes_from_peer) }} / {{ formatBytes(record.bytes_to_peer) }}</td>
						</tr>
						<tr v-if="!loadingAudit && records.length === 0"><td colspan="7" class="text-center text-muted py-4"><LocaleText t="No audit activity matches the selected filters." /></td></tr>
						<tr v-if="loadingAudit"><td colspan="7" class="text-center py-4"><span class="spinner-border spinner-border-sm me-2"></span><LocaleText t="Loading audit records..." /></td></tr>
					</tbody>
				</table>
			</div>
			<div class="card-footer d-flex flex-wrap align-items-center gap-2">
				<small class="text-muted">{{ pagination.total }} <LocaleText t="results" /></small>
				<div class="ms-auto d-flex align-items-center gap-1">
					<button class="btn btn-outline-secondary btn-sm" :disabled="!canGoPrevious" @click="loadAudit(pagination.page - 1)"><LocaleText t="Previous" /></button>
					<button v-for="pageNumber in pageNumbers" :key="pageNumber" class="btn btn-sm" :class="pageNumber === pagination.page ? 'btn-primary' : 'btn-outline-secondary'" :disabled="loadingAudit && pageNumber === pagination.page" @click="loadAudit(pageNumber)">{{ pageNumber }}</button>
					<button class="btn btn-outline-secondary btn-sm" :disabled="!canGoNext" @click="loadAudit(pagination.page + 1)"><LocaleText t="Next page" /></button>
				</div>
				<small class="text-muted ms-auto" v-if="pagination.total_capped"><LocaleText t="Only the first 5,000 matching results are available." /></small>
			</div>
		</div>

		<div class="row g-3 mb-3" v-show="activeTab === 'alerts'">
			<div class="col-12 col-xl-5">
				<div class="card h-100 shadow-sm">
					<div class="card-header d-flex align-items-center gap-2"><i class="bi bi-envelope-exclamation-fill"></i><strong><LocaleText t="Audit alert status" /></strong></div>
					<div class="card-body">
						<div class="alert mb-3" :class="alertReady ? 'alert-success' : 'alert-warning'"><strong><LocaleText :t="alertReady ? 'Alert delivery is ready.' : 'Alert delivery needs attention.'" /></strong><span class="d-block mt-1"><LocaleText :t="alertReady ? 'A tested recipient and ready SMTP configuration are available.' : 'Configure SMTP, enter one recipient, send a test email, then enable alerts.'" /></span></div>
						<dl class="row small mb-0 health-list"><dt class="col-6"><LocaleText t="Last evaluation" /></dt><dd class="col-6">{{ formatTime(alertValue('ran_at')) }}</dd><dt class="col-6"><LocaleText t="Last delivery" /></dt><dd class="col-6">{{ formatTime(alertValue('delivered_at')) }}</dd><dt class="col-6"><LocaleText t="Tested at" /></dt><dd class="col-6">{{ formatTime(alertConfig.alert_tested_at) }}</dd><dt class="col-6"><LocaleText t="Alerts enabled" /></dt><dd class="col-6"><LocaleText :t="alertConfig.alerts_enabled ? 'Enabled' : 'Disabled'" /></dd></dl>
						<hr class="my-3">
						<p class="small text-muted mb-0"><LocaleText t="Alerts are throttled by the cooldown; thresholds and the recipient are set on the right." /></p>
						<p class="alert alert-danger small mb-0 mt-3" v-if="alertValue('last_error', 'error') !== '-'"><strong><LocaleText t="Alert delivery action needed:" /></strong> {{ alertValue('last_error', 'error') }}</p>
						<p class="alert alert-warning small mb-0 mt-3" v-if="alertError"><strong><LocaleText t="Alert status could not be loaded:" /></strong> {{ alertError }}</p>
					</div>
				</div>
			</div>
			<div class="col-12 col-xl-7">
				<div class="card h-100 shadow-sm">
					<div class="card-header d-flex align-items-center gap-2"><i class="bi bi-sliders"></i><strong><LocaleText t="Audit alert settings" /></strong></div>
					<form class="card-body" @submit.prevent="saveAlerts">
						<div class="form-check form-switch mb-3"><input id="alertsEnabled" v-model="alertConfig.alerts_enabled" class="form-check-input" type="checkbox" role="switch"><label class="form-check-label" for="alertsEnabled"><LocaleText t="Enable audit email alerts" /></label></div>
						<div class="row g-3">
							<div class="col-12"><label class="form-label" for="alertRecipient"><LocaleText t="Alert recipient" /></label><input id="alertRecipient" v-model="alertConfig.audit_alert_recipient" class="form-control" type="email" :placeholder="GetLocale('One email address')" required><div class="form-text"><LocaleText t="Use one recipient only. This is separate from the SMTP sender address." /></div></div>
							<div class="col-12 col-md-4"><label class="form-label small" for="deniedThreshold"><LocaleText t="Denied connections threshold" /></label><input id="deniedThreshold" v-model.number="alertConfig.denied_threshold" class="form-control" type="number" min="1" required><div class="form-text"><LocaleText t="Per Peer in five minutes" /></div></div>
							<div class="col-12 col-md-4"><label class="form-label small" for="scanThreshold"><LocaleText t="Scan destinations threshold" /></label><input id="scanThreshold" v-model.number="alertConfig.scan_threshold" class="form-control" type="number" min="1" required><div class="form-text"><LocaleText t="Distinct destination IP and port pairs per Peer" /></div></div>
							<div class="col-12 col-md-4"><label class="form-label small" for="cooldown"><LocaleText t="Cooldown minutes" /></label><input id="cooldown" v-model.number="alertConfig.cooldown_minutes" class="form-control" type="number" min="1" required><div class="form-text"><LocaleText t="For each alert identity" /></div></div>
						</div>
						<p class="small text-muted mt-3 mb-0"><LocaleText t="Default detection: 10 denied connections or 20 distinct destination IP and port pairs for one Peer within five minutes, with a 30-minute cooldown." /></p>
						<div class="d-flex flex-wrap gap-2 mt-3"><button class="btn btn-outline-primary" type="button" :disabled="testingAlerts" @click="sendAlertTest"><span class="spinner-border spinner-border-sm me-2" v-if="testingAlerts"></span><i class="bi bi-send me-2" v-else></i><LocaleText t="Send test email" /></button><button class="btn btn-primary" type="submit" :disabled="savingAlerts"><span class="spinner-border spinner-border-sm me-2" v-if="savingAlerts"></span><i class="bi bi-save me-2" v-else></i><LocaleText t="Save alert settings" /></button></div>
						<p class="alert alert-success small mb-0 mt-3" v-if="alertMessage">{{ alertMessage }}</p><p class="alert alert-danger small mb-0 mt-3" v-if="alertError"><strong><LocaleText t="Alert settings action needed:" /></strong> {{ alertError }}</p>
					</form>
				</div>
			</div>
			<div class="col-12">
				<p class="small text-muted mb-0"><LocaleText t="Settings take effect immediately after saving. Complete a test email before enabling alerts." /></p>
			</div>
		</div>

		<div class="card shadow-sm" v-show="activeTab === 'summary'"><div class="card-header"><i class="bi bi-signpost-split me-2"></i><strong><LocaleText t="Decision meanings" /></strong></div><div class="card-body"><div class="row g-3"><div v-for="decision in decisions" :key="decision" class="col-12 col-md-4"><span class="badge mb-2" :class="decisionClass(decision)">{{ decisionLabel(decision) }}</span><p class="small text-muted mb-0"><LocaleText :t="decisionDescriptions[decision]" /></p></div></div></div></div>
		<p v-if="activeTab === 'summary'" class="small text-muted mb-0 mt-3"><LocaleText t="Summary refreshes every 60 seconds · data is fresh while the collector heartbeat is healthy" /></p>
	</div>

	<Teleport to="body">
		<div v-if="collectorLogsOpen" class="collector-logs-overlay" @click.self="closeCollectorLogs">
			<div class="collector-logs-dialog bg-body shadow" role="dialog" aria-modal="true" aria-labelledby="collector-logs-title" tabindex="-1">
				<div class="collector-logs-header">
					<div>
						<h5 id="collector-logs-title" class="mb-1"><i class="bi bi-terminal me-2"></i><LocaleText t="Collector logs" /></h5>
						<p class="small text-muted mb-0 font-monospace">journalctl -u {{ collectorLogsService }} -n 200 --no-pager -o short-iso</p>
					</div>
					<button type="button" class="btn-close" :title="GetLocale('Close')" :aria-label="GetLocale('Close')" @click="closeCollectorLogs"></button>
				</div>
				<div v-if="collectorLogsLoading" class="collector-logs-empty text-muted">
					<span class="spinner-border spinner-border-sm me-2"></span><LocaleText t="Loading collector logs..." />
				</div>
				<template v-else>
					<p v-if="!collectorLogsAvailable" class="alert alert-warning small mb-2">{{ collectorLogsMessage || GetLocale("Collector logs could not be loaded.") }}</p>
					<div v-if="collectorLogs.length" class="collector-logs-body border rounded">
						<div v-for="(line, index) in collectorLogs" :key="index" class="collector-log-line">{{ line }}</div>
					</div>
					<p v-else-if="!collectorLogsAvailable || !collectorLogsMessage" class="collector-logs-empty text-muted mb-0"><LocaleText t="No collector logs are available (journalctl -u wgd-network-audit-collector.service)." /></p>
				</template>
			</div>
		</div>
	</Teleport>
</template>

<style scoped>
.summary-stat {
	background: var(--bs-tertiary-bg);
	border-radius: var(--bs-border-radius);
	display: flex;
	flex-direction: column;
	gap: .25rem;
	padding: .75rem;
}

.summary-stat small,
.health-list dt {
	color: var(--bs-secondary-color);
	font-weight: 600;
}

.summary-stat strong {
	font-size: 1.15rem;
}

.health-list dd {
	margin-bottom: .45rem;
	overflow-wrap: anywhere;
}

.audit-table thead th {
	white-space: nowrap;
}

.audit-ellipsis {
	display: block;
	overflow: hidden;
	text-overflow: ellipsis;
	white-space: nowrap;
}

.audit-ellipsis-dest {
	max-width: 170px;
}

.audit-ellipsis-key {
	max-width: 230px;
}

.audit-health-pill {
	display: inline-flex;
	align-items: center;
	gap: .35rem;
	padding: .28rem .65rem;
	border: 1px solid var(--bs-border-color);
	border-radius: 999px;
	color: var(--bs-secondary-color);
	font-size: .78rem;
	white-space: nowrap;
}

.audit-health-pill.health-healthy {
	color: var(--bs-success-text-emphasis);
	border-color: var(--bs-success-border-subtle);
	background: var(--bs-success-bg-subtle);
}

.audit-health-pill.health-degraded,
.audit-health-pill.health-stale {
	color: var(--bs-warning-text-emphasis);
	border-color: var(--bs-warning-border-subtle);
	background: var(--bs-warning-bg-subtle);
}

.audit-health-pill.health-failed,
.audit-health-pill.health-missing,
.audit-health-pill.health-error {
	color: var(--bs-danger-text-emphasis);
	border-color: var(--bs-danger-border-subtle);
	background: var(--bs-danger-bg-subtle);
}

.range-pill {
	padding: .25rem .65rem;
	border: 1px solid var(--bs-border-color);
	border-radius: 999px;
	background: transparent;
	color: var(--bs-secondary-color);
	font-size: .78rem;
	white-space: nowrap;
}

.range-pill:hover {
	color: var(--bs-emphasis-color);
}

.range-pill.active {
	color: var(--bs-primary);
	border-color: var(--bs-primary-border-subtle);
	background: var(--bs-primary-bg-subtle);
}

.audit-datetime {
	min-width: 188px;
}

.audit-filter-field {
	min-width: 130px;
}

.audit-filter-narrow {
	min-width: 104px;
}

.audit-filter-search {
	min-width: 220px;
}

.audit-page-size {
	width: auto;
	min-width: 4.5rem;
}

.summary-value {
	display: block;
	margin: .2rem 0;
	color: var(--bs-emphasis-color);
	font-size: 1.5rem;
	font-weight: 700;
	line-height: 1.2;
}

.audit-health-grid {
	display: grid;
	grid-template-columns: repeat(3, minmax(0, 1fr));
	gap: 1rem 1.5rem;
}

.audit-health-label {
	display: block;
	color: var(--bs-secondary-color);
	font-size: .75rem;
}

.audit-health-value {
	display: block;
	overflow-wrap: anywhere;
	font-size: .86rem;
}

@media (max-width: 768px) {
	.audit-health-grid {
		grid-template-columns: 1fr 1fr;
	}
}

.collector-logs-overlay {
	position: fixed;
	inset: 0;
	z-index: 9999;
	display: flex;
	align-items: flex-start;
	justify-content: center;
	padding: 1.5rem;
	overflow-y: auto;
	background-color: rgb(0 0 0 / 45%);
	backdrop-filter: blur(2px);
	-webkit-backdrop-filter: blur(2px);
}

.collector-logs-dialog {
	display: flex;
	flex-direction: column;
	gap: 0.75rem;
	width: min(960px, 100%);
	max-height: calc(100vh - 3rem);
	padding: 1.25rem;
	border: 1px solid var(--bs-border-color);
	border-radius: 8px;
}

.collector-logs-header {
	display: flex;
	align-items: flex-start;
	gap: 0.75rem;
}

.collector-logs-header h5 {
	font-size: 1rem;
	font-weight: 650;
}

.collector-logs-body {
	flex: 1 1 auto;
	min-height: 0;
	padding: 0.75rem;
	overflow: auto;
	border: 1px solid var(--bs-border-color);
	border-radius: 6px;
	background: var(--bs-tertiary-bg);
	font-family: var(--bs-font-monospace);
	font-size: 0.76rem;
	line-height: 1.5;
}

.collector-log-line {
	white-space: pre-wrap;
	overflow-wrap: anywhere;
}

.collector-logs-empty {
	padding: 1.5rem 0;
	text-align: center;
	font-size: 0.86rem;
}

.audit-table thead th {
	background: var(--bs-tertiary-bg);
	color: var(--bs-secondary-color);
	font-size: .78rem;
	font-weight: 600;
}

.spin {
	animation: spin .8s linear infinite;
}

@keyframes spin {
	to { transform: rotate(360deg); }
}
</style>
