console.log("BDR Background Service Worker Loaded");

const DEFAULT_BACKEND_BASE_URL = "http://127.0.0.1:5050";
const DEFAULT_MIRROR_BACKEND_BASE_URL = "http://192.168.63.134:5000";
const DEFAULT_WAZUH_BRIDGE_URL = "http://192.168.63.1:5501/wazuh-event";
const DEFAULT_DEVICE_NAME = "";
const DEFAULT_USER_NAME = "";
const EXTENSION_VERSION = "2.0.0";
const HEARTBEAT_ALARM_NAME = "bdr-heartbeat";
const PENDING_TELEMETRY_KEY = "pendingPrimaryTelemetry";
const EXTENSION_INSTANCE_ID_KEY = "extensionInstanceId";
const BACKEND_FALLBACK_BASE_URLS = [
  "http://192.168.63.1:5050",
  "http://127.0.0.1:5050",
  "http://localhost:5050",
  "http://172.22.96.249:5050"
];
const LEGACY_BACKEND_BASE_URLS = new Set([
  "http://127.0.0.1:5050",
  "http://localhost:5050",
  "http://192.168.63.134:5000",
  "http://192.168.63.1:5050",
  "http://192.168.63.134:5050",
  "http://172.22.96.249:5050"
]);
const NAVIGATION_DEDUP_WINDOW_MS = 2500;

const visitHistory = new Map();
const recentNavigationEvents = new Map();

const SUSPICIOUS_DOMAINS = [
  "phishing-test.local",
  "testphp.vulnweb.com",
  "downloads.test.local",
  "example.com"
];

const systemMetrics = {
  extensionStartTime: Date.now(),
  heartbeatCount: 0,
  urlsAnalyzed: 0,
  alertsTriggered: 0
};

function buildGeneratedLabel(prefix, token) {
  return `${prefix}-${String(token || "unknown").toUpperCase().slice(0, 8)}`;
}

async function getOrCreateExtensionInstanceId() {
  const stored = await chrome.storage.local.get([EXTENSION_INSTANCE_ID_KEY]);
  if (stored[EXTENSION_INSTANCE_ID_KEY]) {
    return stored[EXTENSION_INSTANCE_ID_KEY];
  }

  const generatedId = (self.crypto?.randomUUID?.() || `${Date.now()}-${Math.random()}`)
    .replace(/[^a-zA-Z0-9]/g, "")
    .slice(0, 12);

  await chrome.storage.local.set({ [EXTENSION_INSTANCE_ID_KEY]: generatedId });
  return generatedId;
}

async function inferChromeProfileUserName() {
  if (!chrome.identity?.getProfileUserInfo) {
    return "";
  }

  try {
    const profile = await chrome.identity.getProfileUserInfo();
    const email = (profile?.email || "").trim();
    if (!email) {
      return "";
    }

    return email.split("@")[0] || email;
  } catch (error) {
    console.warn("BDR Unable to resolve Chrome profile identity:", error);
    return "";
  }
}

async function initializeIdentityDefaults() {
  const stored = await chrome.storage.local.get(["deviceName", "userName"]);
  const updates = {};
  const instanceId = await getOrCreateExtensionInstanceId();

  if (!stored.deviceName || !String(stored.deviceName).trim()) {
    let platformName = "CHROME";
    try {
      const platformInfo = await chrome.runtime.getPlatformInfo();
      platformName = String(platformInfo?.os || "chrome").toUpperCase();
    } catch {}

    updates.deviceName = buildGeneratedLabel(platformName, instanceId);
  }

  if (!stored.userName || !String(stored.userName).trim()) {
    const inferredUserName = await inferChromeProfileUserName();
    updates.userName = inferredUserName || buildGeneratedLabel("USER", instanceId);
  }

  if (Object.keys(updates).length) {
    await chrome.storage.local.set(updates);
  }
}

async function getSettings() {
  await initializeIdentityDefaults();
  const stored = await chrome.storage.local.get([
    "backendBaseUrl",
    "mirrorBackendBaseUrl",
    "wazuhBridgeUrl",
    "deviceName",
    "userName"
  ]);

  let backendBaseUrl = (stored.backendBaseUrl || DEFAULT_BACKEND_BASE_URL).replace(/\/+$/, "");
  let mirrorBackendBaseUrl = (stored.mirrorBackendBaseUrl || DEFAULT_MIRROR_BACKEND_BASE_URL).replace(/\/+$/, "");
  const wazuhBridgeUrl = (stored.wazuhBridgeUrl || DEFAULT_WAZUH_BRIDGE_URL).trim();

  if (LEGACY_BACKEND_BASE_URLS.has(backendBaseUrl)) {
    backendBaseUrl = DEFAULT_BACKEND_BASE_URL;
  }

  if (mirrorBackendBaseUrl === "http://192.168.63.134:5000") {
    mirrorBackendBaseUrl = DEFAULT_MIRROR_BACKEND_BASE_URL;
  }

  const storedWazuhBridgeUrl = (wazuhBridgeUrl || "").replace(/\/+$/, "");
  const normalizedDefaultWazuhBridgeUrl = DEFAULT_WAZUH_BRIDGE_URL.replace(/\/+$/, "");
  const migratedWazuhBridgeUrl =
    storedWazuhBridgeUrl === "http://127.0.0.1:5501/wazuh-event" ||
    storedWazuhBridgeUrl === "http://localhost:5501/wazuh-event"
      ? normalizedDefaultWazuhBridgeUrl
      : storedWazuhBridgeUrl || normalizedDefaultWazuhBridgeUrl;

  return {
    backendBaseUrl,
    mirrorBackendBaseUrl,
    wazuhBridgeUrl: migratedWazuhBridgeUrl,
    deviceName: stored.deviceName || DEFAULT_DEVICE_NAME,
    userName: stored.userName || DEFAULT_USER_NAME
  };
}

async function buildUrl(path) {
  const { backendBaseUrl } = await getSettings();
  return `${backendBaseUrl}${path}`;
}

async function getBackendCandidateUrls(path) {
  const { backendBaseUrl } = await getSettings();
  const seen = new Set();
  const baseUrls = [backendBaseUrl, ...BACKEND_FALLBACK_BASE_URLS].filter(Boolean);
  const candidates = [];

  for (const baseUrl of baseUrls) {
    const normalized = baseUrl.replace(/\/+$/, "");
    if (!normalized || seen.has(normalized)) {
      continue;
    }
    seen.add(normalized);
    candidates.push({
      baseUrl: normalized,
      endpointUrl: `${normalized}${path}`
    });
  }

  return candidates;
}

async function persistWorkingBackendBaseUrl(baseUrl) {
  const { backendBaseUrl } = await getSettings();
  if (baseUrl && baseUrl !== backendBaseUrl) {
    await chrome.storage.local.set({ backendBaseUrl: baseUrl });
  }
}

async function buildMirrorUrl(path) {
  const { mirrorBackendBaseUrl } = await getSettings();
  return `${mirrorBackendBaseUrl}${path}`;
}

function getMirrorFallbackPath(path) {
  if (path === "/analyze" || path === "/visit" || path === "/heartbeat" || path === "/event") {
    return "/event";
  }
  return path;
}

async function getBaseMetadata() {
  const settings = await getSettings();

  return {
    device_name: settings.deviceName,
    user_name: settings.userName,
    browser_name: "Chrome",
    extension_version: EXTENSION_VERSION,
    timestamp: new Date().toISOString()
  };
}

function isBrowserInternal(url) {
  return (
    !url ||
    url.startsWith("chrome://") ||
    url.startsWith("chrome-extension://") ||
    url.startsWith("edge://") ||
    url.startsWith("about:")
  );
}

function getDomain(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return "";
  }
}

function getNormalizedSearchQuery(rawValue) {
  if (!rawValue) {
    return "";
  }

  return rawValue.replace(/\+/g, " ").trim();
}

function extractSearchQuery(url) {
  try {
    const parsed = new URL(url);
    const domain = parsed.hostname.toLowerCase();
    const params = parsed.searchParams;

    if (domain.includes("google.")) {
      return getNormalizedSearchQuery(params.get("q"));
    }

    if (domain.includes("bing.com")) {
      return getNormalizedSearchQuery(params.get("q"));
    }

    if (domain.includes("search.yahoo.com")) {
      return getNormalizedSearchQuery(params.get("p"));
    }

    if (domain.includes("duckduckgo.com")) {
      return getNormalizedSearchQuery(params.get("q"));
    }

    if (domain.includes("search.brave.com")) {
      return getNormalizedSearchQuery(params.get("q"));
    }

    if (domain.includes("youtube.com")) {
      return getNormalizedSearchQuery(params.get("search_query"));
    }

    return "";
  } catch {
    return "";
  }
}

function shouldSkipDuplicateNavigation(tabId, url) {
  if (!tabId || !url) {
    return false;
  }

  const key = `${tabId}:${url}`;
  const now = Date.now();
  const lastSeenAt = recentNavigationEvents.get(key);

  recentNavigationEvents.set(key, now);

  for (const [existingKey, timestamp] of recentNavigationEvents.entries()) {
    if (now - timestamp > NAVIGATION_DEDUP_WINDOW_MS) {
      recentNavigationEvents.delete(existingKey);
    }
  }

  return typeof lastSeenAt === "number" && now - lastSeenAt < NAVIGATION_DEDUP_WINDOW_MS;
}

function isSuspiciousDomain(url) {
  const domain = getDomain(url);
  return SUSPICIOUS_DOMAINS.includes(domain);
}

function isExecutableDownload(filename) {
  return /\.(exe|msi|bat|cmd|ps1|scr|com)$/i.test(filename || "");
}

function createDocumentPayload(eventType, metadata, extra = {}) {
  return {
    event_type: eventType,
    timestamp: new Date().toISOString(),
    device_name: metadata.device_name,
    user_name: metadata.user_name,
    browser_name: metadata.browser_name,
    extension_version: metadata.extension_version,
    url: extra.url || "",
    domain: extra.domain || getDomain(extra.url || ""),
    page_title: extra.page_title || "",
    referrer: extra.referrer || "",
    search_query: extra.search_query || "",
    file_name: extra.file_name || "",
    file_hash: extra.file_hash || "",
    process_name: extra.process_name || "",
    visit_duration_seconds: extra.visit_duration_seconds ?? null,
    extension_uptime_seconds: extra.extension_uptime_seconds ?? 0,
    heartbeat_count: extra.heartbeat_count ?? 0,
    urls_analyzed: extra.urls_analyzed ?? 0,
    alerts_triggered: extra.alerts_triggered ?? 0,
    chrome_version: extra.chrome_version || "",
    risk_level: extra.risk_level || "",
    severity: extra.severity || "",
    action_taken: extra.action_taken || "",
    risk_score: extra.risk_score || 0,
    reasons: extra.reasons || []
  };
}

async function saveTelemetryEntry(entry) {
  const result = await chrome.storage.local.get(["telemetryLogs"]);
  const logs = result.telemetryLogs || [];

  logs.unshift({
    time: new Date().toISOString(),
    ...entry
  });

  const trimmed = logs.slice(0, 50);
  await chrome.storage.local.set({ telemetryLogs: trimmed });
}

async function setBackendDiagnostics(update) {
  const result = await chrome.storage.local.get(["backendDiagnostics"]);
  const diagnostics = {
    ...(result.backendDiagnostics || {}),
    ...update,
    updatedAt: new Date().toISOString()
  };
  await chrome.storage.local.set({ backendDiagnostics: diagnostics });
}

async function getPendingTelemetryQueue() {
  const result = await chrome.storage.local.get([PENDING_TELEMETRY_KEY]);
  return result[PENDING_TELEMETRY_KEY] || [];
}

async function setPendingTelemetryQueue(queue) {
  await chrome.storage.local.set({ [PENDING_TELEMETRY_KEY]: queue.slice(-200) });
}

async function enqueuePendingTelemetry(path, payload) {
  const queue = await getPendingTelemetryQueue();
  queue.push({
    path,
    payload,
    queuedAt: new Date().toISOString()
  });
  await setPendingTelemetryQueue(queue);
}

async function postJsonWithUrl(endpointUrl, payload) {
  try {
    const res = await fetch(endpointUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify(payload)
    });

    const contentType = res.headers.get("content-type") || "";
    let data;

    if (contentType.includes("application/json")) {
      data = await res.json();
    } else {
      const text = await res.text();
      data = {
        status: "error",
        message: `Expected JSON but received ${contentType || "unknown content type"}`,
        raw_response: text.slice(0, 300)
      };
    }

    return { ok: res.ok, data, endpointUrl };
  } catch (err) {
    await setBackendDiagnostics({
      lastError: err.message,
      lastFailedEndpointUrl: endpointUrl
    });
    return {
      ok: false,
      data: { status: "error", message: err.message },
      endpointUrl
    };
  }
}

async function postJson(path, payload) {
  const candidates = await getBackendCandidateUrls(path);
  let lastResponse = null;

  for (const candidate of candidates) {
    const response = await postJsonWithUrl(candidate.endpointUrl, payload);
    if (response.ok) {
      await persistWorkingBackendBaseUrl(candidate.baseUrl);
      return response;
    }
    lastResponse = response;
  }

  const { mirrorBackendBaseUrl } = await getSettings();
  if (mirrorBackendBaseUrl) {
    const mirrorEndpointUrl = await buildMirrorUrl(getMirrorFallbackPath(path));
    const mirrorResponse = await postJsonWithUrl(mirrorEndpointUrl, payload);
    if (mirrorResponse.ok) {
      return {
        ...mirrorResponse,
        data: {
          ...mirrorResponse.data,
          backend_fallback: "mirror"
        }
      };
    }
    lastResponse = mirrorResponse;
  }

  return lastResponse || {
    ok: false,
    data: { status: "error", message: "No backend candidates available" }
  };
}

async function postJsonPrimaryOnly(path, payload) {
  const candidates = await getBackendCandidateUrls(path);
  let lastResponse = null;

  for (const candidate of candidates) {
    const response = await postJsonWithUrl(candidate.endpointUrl, payload);
    if (response.ok) {
      await persistWorkingBackendBaseUrl(candidate.baseUrl);
      return response;
    }
    lastResponse = response;
  }

  return lastResponse || {
    ok: false,
    data: { status: "error", message: "No primary backend candidates available" }
  };
}

async function mirrorToKali(payload) {
  const { mirrorBackendBaseUrl } = await getSettings();
  if (!mirrorBackendBaseUrl) {
    return;
  }

  const endpointUrl = await buildMirrorUrl("/event");
  const response = await postJsonWithUrl(endpointUrl, payload);

  try {
    if (!response.ok) {
      console.error("BDR Kali mirror failed:", response.data);
    } else {
      console.log("BDR Kali mirror response:", response.data);
    }
  } catch (err) {
    console.error("BDR Kali mirror failed:", err);
  }
}

function responseAction(responseData) {
  return responseData.action_taken || responseData.action || "";
}

function responseSeverity(responseData) {
  return responseData.risk_level || responseData.severity || "";
}

function shouldMirrorToWazuh(kind, payload, responseData) {
  if (kind === "alert") {
    return true;
  }

  const action = String(responseAction(responseData)).toUpperCase();
  const severity = String(responseSeverity(responseData)).toUpperCase();
  const riskScore = Number(responseData.risk_final_score || responseData.risk_score || payload.risk_score || 0);

  if (action === "BLOCK" || action === "WARN" || action === "ALERT" || action === "OBSERVE") {
    return true;
  }

  if (severity === "HIGH" || severity === "CRITICAL" || severity === "MEDIUM") {
    return true;
  }

  return riskScore >= 20;
}

async function mirrorToWazuhBridge(kind, payload, responseData) {
  const settings = await getSettings();
  if (!settings.wazuhBridgeUrl) {
    return;
  }

  if (!shouldMirrorToWazuh(kind, payload, responseData)) {
    return;
  }

  const wazuhPayload = {
    ...payload,
    event_id: responseData.event_id || "",
    correlation_id: responseData.correlation_trace_id || responseData.correlation_id || "",
    incident_id: responseData.incident_id || "",
    risk_level: responseData.risk_level || responseData.severity || payload.risk_level || "",
    severity: responseData.severity || responseData.risk_level || payload.severity || "",
    risk_score: responseData.risk_final_score || responseData.risk_score || payload.risk_score || 0,
    action_taken: responseData.action_taken || responseData.action || payload.action_taken || payload.action || "",
    action_status: responseData.action_status || "",
    reasons: responseData.reasons || payload.reasons || [],
    backend_target: settings.backendBaseUrl,
    mirror_target: settings.mirrorBackendBaseUrl
  };

  const response = await postJsonWithUrl(settings.wazuhBridgeUrl, wazuhPayload);

  if (!response.ok) {
    console.error("BDR Wazuh bridge failed:", response.data);
  } else {
    console.log("BDR Wazuh bridge response:", response.data);
  }
}

function normalizeTelemetryEntry(kind, payload, response) {
  const data = response.data || {};

  if (kind === "analyze") {
    return {
      event_type: data.event_type || payload.event_type || "visit",
      url: payload.url || "",
      severity: data.risk_level || data.severity || "unknown",
      risk_score: data.risk_final_score || data.risk_score || 0,
      action: data.action_taken || data.action || "none",
      event_id: data.event_id || "",
      correlation_id: data.correlation_trace_id || data.correlation_id || "",
      incident_id: data.incident_id || "",
      status: data.status || (response.ok ? "success" : "failed")
    };
  }

  return {
    event_type: payload.event_type || "",
    url: payload.url || "",
    severity: data.risk_level || data.severity || payload.risk_level || payload.severity || kind,
    risk_score: data.risk_score || payload.risk_score || 0,
    action: data.action_taken || data.action || payload.action_taken || payload.action || "none",
    event_id: data.alert_id || data.visit_id || data.heartbeat_id || "",
    correlation_id: data.correlation_id || "",
    incident_id: data.incident_id || "",
    status: data.status || (response.ok ? "success" : "failed")
  };
}

async function sendAnalyzeEvent(payload) {
  console.log("BDR Sending analyze payload:", payload);
  const response = await postJson("/analyze", payload);
  await finalizePrimaryDelivery("/analyze", payload, response);
  await mirrorToKali(payload);
  await mirrorToWazuhBridge("analyze", payload, response.data || {});

  if (!response.ok) {
    console.error("BDR Analyze failed:", response.data);
  } else {
    console.log("BDR Analyze response:", response.data);
  }

  await saveTelemetryEntry(normalizeTelemetryEntry("analyze", payload, response));
  return response.data;
}

async function sendVisitEvent(payload) {
  console.log("BDR Sending visit payload:", payload);
  const response = await postJson("/visit", payload);
  await finalizePrimaryDelivery("/visit", payload, response);
  await mirrorToKali(payload);
  await mirrorToWazuhBridge("visit", payload, response.data || {});

  if (!response.ok) {
    console.error("BDR Visit log failed:", response.data);
  }

  await saveTelemetryEntry(normalizeTelemetryEntry("visit", payload, response));
  return response.data;
}

async function sendAlertEvent(payload) {
  console.log("BDR Sending alert payload:", payload);
  const response = await postJson("/event", payload);
  await finalizePrimaryDelivery("/event", payload, response);
  await mirrorToKali(payload);
  await mirrorToWazuhBridge("alert", payload, response.data || {});

  if (!response.ok) {
    console.error("BDR Alert failed:", response.data);
  }

  await saveTelemetryEntry(normalizeTelemetryEntry("alert", payload, response));
  return response.data;
}

async function sendHeartbeatEvent(payload) {
  console.log("BDR Sending heartbeat payload:", payload);
  const response = await postJson("/heartbeat", payload);
  await finalizePrimaryDelivery("/heartbeat", payload, response);
  await mirrorToKali(payload);
  await mirrorToWazuhBridge("heartbeat", payload, response.data || {});

  if (!response.ok) {
    console.error("BDR Heartbeat failed:", response.data);
  }

  await saveTelemetryEntry(normalizeTelemetryEntry("heartbeat", payload, response));
  return response.data;
}

async function checkBackendHealth() {
  const candidates = await getBackendCandidateUrls("/");
  const failures = [];

  for (const candidate of candidates) {
    try {
      const res = await fetch(candidate.endpointUrl, { method: "GET" });
      if (res.ok || res.type === "opaque") {
        await persistWorkingBackendBaseUrl(candidate.baseUrl);
        await setBackendDiagnostics({
          lastHealthStatus: "reachable",
          lastReachableBackendBaseUrl: candidate.baseUrl,
          lastHealthHttpStatus: res.status || 0,
          lastError: ""
        });
        console.log("BDR Backend health status:", res.status || 0, candidate.endpointUrl);
        await flushPendingTelemetry();
        return true;
      }
    } catch (err) {
      try {
        const res = await fetch(candidate.endpointUrl, { method: "GET", mode: "no-cors" });
        if (res.type === "opaque") {
          await persistWorkingBackendBaseUrl(candidate.baseUrl);
          await setBackendDiagnostics({
            lastHealthStatus: "reachable",
            lastReachableBackendBaseUrl: candidate.baseUrl,
            lastHealthHttpStatus: 0,
            lastError: ""
          });
          console.log("BDR Backend health status:", 0, candidate.endpointUrl);
          await flushPendingTelemetry();
          return true;
        }
      } catch (fallbackErr) {
        failures.push(`${candidate.endpointUrl} -> ${fallbackErr.message}`);
      }
    }
  }

  const { mirrorBackendBaseUrl } = await getSettings();
  if (mirrorBackendBaseUrl) {
    try {
      const res = await fetch(`${mirrorBackendBaseUrl}/`, { method: "GET" });
      if (res.ok) {
        await setBackendDiagnostics({
          lastHealthStatus: "primary_unreachable_mirror_reachable",
          lastReachableBackendBaseUrl: mirrorBackendBaseUrl,
          lastHealthHttpStatus: res.status || 0
        });
        console.warn("BDR primary backend unavailable; Kali mirror is reachable.");
        return true;
      }
    } catch (err) {
      failures.push(`${mirrorBackendBaseUrl}/ -> ${err.message}`);
    }
  }

  console.error("BDR Health check failed:", failures.join(" | "));
  await setBackendDiagnostics({
    lastHealthStatus: "unreachable",
    lastError: failures.join(" | ")
  });

  return false;
}

async function flushPendingTelemetry() {
  const queue = await getPendingTelemetryQueue();
  if (!queue.length) {
    await setBackendDiagnostics({ pendingTelemetryCount: 0 });
    return;
  }

  const remaining = [];
  for (const item of queue) {
    const response = await postJsonPrimaryOnly(item.path, item.payload);
    if (!response.ok) {
      remaining.push(item);
    }
  }

  await setPendingTelemetryQueue(remaining);
  if (remaining.length) {
    console.warn(`BDR pending telemetry still queued: ${remaining.length}`);
  } else {
    console.log("BDR pending telemetry flushed to primary backend");
  }
  await setBackendDiagnostics({ pendingTelemetryCount: remaining.length });
}

async function finalizePrimaryDelivery(path, payload, response) {
  if (!response.ok || response.data?.backend_fallback === "mirror") {
    await enqueuePendingTelemetry(path, payload);
  }
}

function scheduleHeartbeatAlarm() {
  if (!chrome.alarms) {
    return;
  }

  chrome.alarms.create(HEARTBEAT_ALARM_NAME, {
    periodInMinutes: 1
  });
}

async function trackNavigation(tabId, url, pageTitle = "") {
  if (!url || isBrowserInternal(url) || shouldSkipDuplicateNavigation(tabId, url)) {
    return null;
  }

  const metadata = await getBaseMetadata();
  const searchQuery = extractSearchQuery(url);
  const eventType = isSuspiciousDomain(url)
    ? "suspicious_domain"
    : searchQuery
      ? "search"
      : "url_visit";

  visitHistory.set(tabId, {
    url,
    title: pageTitle || "(no title)",
    startTime: Date.now(),
    searchQuery
  });

  systemMetrics.urlsAnalyzed += 1;

  const payload = createDocumentPayload(eventType, metadata, {
    url,
    domain: getDomain(url),
    page_title: pageTitle || "(no title)",
    referrer: "",
    search_query: searchQuery
  });

  return sendAnalyzeEvent(payload);
}

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== "complete" || !tab.url || isBrowserInternal(tab.url)) {
    return;
  }

  const pageTitle = tab.title || "(no title)";
  const result = await trackNavigation(tabId, tab.url, pageTitle);

  if (tab.id && result) {
    if (result.action_taken === "BLOCK" || result.action === "block") {
      systemMetrics.alertsTriggered += 1;
      chrome.tabs.sendMessage(tab.id, {
        type: "BLOCK_PAGE",
        data: {
          reasons: result.reasons || ["Critical risk detected"],
          risk_score: result.risk_final_score || result.risk_score || 100,
          severity: result.risk_level || result.severity || "critical"
        }
      });
    } else if (
      result.action_taken === "WARN" ||
      result.action === "alert" ||
      result.action === "observe"
    ) {
      systemMetrics.alertsTriggered += 1;
      chrome.tabs.sendMessage(tab.id, {
        type: "SHOW_WARNING",
        data: {
          reasons: result.reasons || ["High risk detected"],
          risk_score: result.risk_final_score || result.risk_score || 70,
          severity: result.risk_level || result.severity || "high"
        }
      });
    }
  }
});

if (chrome.webNavigation) {
  chrome.webNavigation.onCommitted.addListener(async (details) => {
    if (details.frameId !== 0 || !details.url) {
      return;
    }

    try {
      const tab = await chrome.tabs.get(details.tabId);
      await trackNavigation(details.tabId, details.url, tab?.title || "");
    } catch (error) {
      console.error("BDR webNavigation onCommitted failed:", error);
    }
  });

  chrome.webNavigation.onHistoryStateUpdated.addListener(async (details) => {
    if (details.frameId !== 0 || !details.url) {
      return;
    }

    try {
      const tab = await chrome.tabs.get(details.tabId);
      await trackNavigation(details.tabId, details.url, tab?.title || "");
    } catch (error) {
      console.error("BDR webNavigation onHistoryStateUpdated failed:", error);
    }
  });
}

chrome.tabs.onRemoved.addListener(async (tabId) => {
  const visit = visitHistory.get(tabId);
  if (!visit) return;

  const duration = Math.round((Date.now() - visit.startTime) / 1000);
  const metadata = await getBaseMetadata();

  const payload = createDocumentPayload("url_visit", metadata, {
    url: visit.url,
    domain: getDomain(visit.url),
    page_title: visit.title,
    visit_duration_seconds: duration,
    search_query: visit.searchQuery || "",
    reasons: [`visit_duration_seconds:${duration}`]
  });

  await sendVisitEvent(payload);
  visitHistory.delete(tabId);
});

chrome.downloads.onCreated.addListener(async (item) => {
  if (!item || !item.url) return;

  const resolvedUrl = item.finalUrl || item.url;
  const fileName = item.filename
    ? item.filename.split("\\").pop().split("/").pop()
    : resolvedUrl.split("/").pop();
  const metadata = await getBaseMetadata();

  const payload = createDocumentPayload("file_download", metadata, {
    url: resolvedUrl,
    domain: getDomain(resolvedUrl),
    file_name: fileName || "",
    reasons: isExecutableDownload(fileName) ? ["executable_download"] : []
  });

  const result = await sendAnalyzeEvent(payload);

  if (result) {
    const action = String(result.action_taken || result.action || "").toUpperCase();
    if (action === "OBSERVE" || action === "ALERT" || action === "WARN" || action === "BLOCK") {
      systemMetrics.alertsTriggered += 1;
    }
  }
});

async function sendHeartbeat() {
  const uptime = Math.round((Date.now() - systemMetrics.extensionStartTime) / 1000);
  const metadata = await getBaseMetadata();

  const payload = createDocumentPayload("heartbeat", metadata, {
    extension_uptime_seconds: uptime,
    heartbeat_count: systemMetrics.heartbeatCount,
    urls_analyzed: systemMetrics.urlsAnalyzed,
    alerts_triggered: systemMetrics.alertsTriggered,
    chrome_version: "unknown",
    reasons: [
      `extension_uptime_seconds:${uptime}`,
      `heartbeat_count:${systemMetrics.heartbeatCount}`,
      `urls_analyzed:${systemMetrics.urlsAnalyzed}`,
      `alerts_triggered:${systemMetrics.alertsTriggered}`,
      "chrome_version:unknown"
    ]
  });

  const result = await sendHeartbeatEvent(payload);
  if (result && (result.status === "success" || result.status === "ok")) {
    systemMetrics.heartbeatCount += 1;
  }
}

checkBackendHealth();
sendHeartbeat();
scheduleHeartbeatAlarm();
flushPendingTelemetry();

initializeIdentityDefaults().then(() => getSettings()).then((settings) => {
  chrome.storage.local.set({
    backendBaseUrl: settings.backendBaseUrl,
    mirrorBackendBaseUrl: settings.mirrorBackendBaseUrl,
    deviceName: settings.deviceName,
    userName: settings.userName
  });
});

if (chrome.alarms) {
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === HEARTBEAT_ALARM_NAME) {
      sendHeartbeat();
    }
  });
}

// Report extension install events to backend for telemetry
try {
  chrome.runtime.onInstalled.addListener(async (details) => {
    try {
      const metadata = await getBaseMetadata();
      const payload = createDocumentPayload("extension_event", metadata, {
        event_type: "extension_installed",
        url: "",
        domain: "",
        page_title: "",
        referrer: "",
        reasons: [details.reason || "installed"],
        telemetry: { installDetails: details }
      });
      await sendAnalyzeEvent(payload);
    } catch (e) {}
  });
} catch (e) {}

chrome.runtime.onMessage.addListener(async (message, sender, sendResponse) => {
  console.log("BDR Background received:", message);

  if (message.type === "GET_BACKEND_URL") {
    getSettings().then((settings) => {
      chrome.storage.local.get(["backendDiagnostics"]).then((result) => {
        sendResponse({
          backendBaseUrl: settings.backendBaseUrl,
          mirrorBackendBaseUrl: settings.mirrorBackendBaseUrl,
          wazuhBridgeUrl: settings.wazuhBridgeUrl,
          healthUrl: `${settings.backendBaseUrl}/`,
          analyzeUrl: `${settings.backendBaseUrl}/analyze`,
          eventUrl: `${settings.backendBaseUrl}/event`,
          visitUrl: `${settings.backendBaseUrl}/visit`,
          heartbeatUrl: `${settings.backendBaseUrl}/heartbeat`,
          deviceName: settings.deviceName,
          userName: settings.userName,
          backendDiagnostics: result.backendDiagnostics || {}
        });
      });
    });
    return true;
  }

  if (message.type === "SAVE_SETTINGS") {
    chrome.storage.local
      .set({
        backendBaseUrl: (message.backendBaseUrl || DEFAULT_BACKEND_BASE_URL).trim(),
        mirrorBackendBaseUrl: (message.mirrorBackendBaseUrl || DEFAULT_MIRROR_BACKEND_BASE_URL).trim(),
        wazuhBridgeUrl: (message.wazuhBridgeUrl || DEFAULT_WAZUH_BRIDGE_URL).trim(),
        deviceName: (message.deviceName || DEFAULT_DEVICE_NAME).trim(),
        userName: (message.userName || DEFAULT_USER_NAME).trim()
      })
      .then(() => sendResponse({ status: "success" }))
      .catch((error) => sendResponse({ status: "error", message: error.message }));
    return true;
  }

  if (message.type === "EXTENSION_TAMPER") {
    getBaseMetadata()
      .then((metadata) =>
        sendAlertEvent({
          ...createDocumentPayload("tamper", metadata, {
            url: message.url || "",
            domain: getDomain(message.url || ""),
            risk_score: message.risk_score || 80,
            reasons: [message.reason || "Unknown tamper event"]
          })
        })
      )
      .then(sendResponse);
    return true;
  }

  if (message.type === "PAGE_SIGNALS") {
    // Received site-level signals (external scripts, forms, password fields, iframes)
    try {
      const metadata = await getBaseMetadata();
      const extra = {
        url: message.payload.url || "",
        domain: message.payload.domain || getDomain(message.payload.url || ""),
        page_title: message.payload.page_title || "",
        referrer: message.payload.referrer || "",
        search_query: "",
        reasons: ["page_signals_collected"],
        telemetry: message.payload
      };
      const payload = createDocumentPayload("page_signals", metadata, extra);
      const result = await sendAnalyzeEvent(payload);
      sendResponse({ ok: true, data: result });
    } catch (err) {
      sendResponse({ ok: false, error: String(err) });
    }
    return true;
  }

  if (message.type === "SUBMIT_FORM") {
    // Received redacted form data from content script; handle asynchronously
    (async () => {
      try {
        // Ask backend whether this extension is allowed/denied
        const extCheck = await postJson("/extensions/check", { extension_id: chrome.runtime.id });
        const extDecision = (extCheck && extCheck.data) || {};

        if (extCheck && extCheck.ok && (extDecision.action === "BLOCK" || extDecision.action === "block")) {
          // Backend says extension is denied — instruct content script to BLOCK immediately
          sendResponse({ ok: true, decision_action: "BLOCK", data: { reason: extDecision.reason || "extension denylist" } });
          return;
        }

        // Otherwise continue to analyze the form payload
        const metadata = await getBaseMetadata();
        const extra = {
          url: message.payload.url || "",
          domain: message.payload.domain || getDomain(message.payload.url || ""),
          page_title: message.payload.page_title || "",
          referrer: message.payload.referrer || "",
          search_query: "",
          reasons: ["form_submit_detected"],
          telemetry: { form_data: message.payload.form_data }
        };

        const payload = createDocumentPayload("form_submit", metadata, extra);

        // If extension check returned WARN, attach that reason to telemetry so operators can triage
        if (extCheck && extCheck.ok && (extDecision.action === "WARN" || extDecision.action === "warn")) {
          payload.reasons = (payload.reasons || []).concat([`extension_warn: ${extDecision.reason || "unknown"}`]);
        }

        const result = await sendAnalyzeEvent(payload);

        // Return backend decision to content script
        sendResponse({ ok: true, decision_action: result.action_taken || result.action || "", data: result });
      } catch (err) {
        // On error, fallback to asking backend analyze and return its decision if possible
        try {
          const metadata = await getBaseMetadata();
          const payload = createDocumentPayload("form_submit", metadata, {
            url: message.payload.url || "",
            domain: message.payload.domain || getDomain(message.payload.url || ""),
            telemetry: { form_data: message.payload.form_data },
            reasons: ["form_submit_detected", "extension_check_failed"]
          });
          const result = await sendAnalyzeEvent(payload);
          sendResponse({ ok: true, decision_action: result.action_taken || result.action || "", data: result });
        } catch (e) {
          sendResponse({ ok: false, error: String(err) });
        }
      }
    })();

    return true;
  }

  if (message.type === "EXECUTION_EVENT") {
    getBaseMetadata()
      .then((metadata) =>
        sendAnalyzeEvent({
          ...createDocumentPayload("file_execution", metadata, {
            url: message.url || "",
            domain: getDomain(message.url || ""),
            file_name: message.file_name || "",
            file_hash: message.file_hash || "",
            process_name: message.process_name || "",
            reasons: ["execution_attempt"]
          })
        })
      )
      .then(sendResponse);
    return true;
  }

  sendResponse({ status: "ignored" });
  return true;
});
