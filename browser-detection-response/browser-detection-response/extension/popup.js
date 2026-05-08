async function loadSettings() {
  const status = document.getElementById("settingsStatus");
  const diagnosticsContainer = document.getElementById("backendDiagnostics");

  chrome.runtime.sendMessage({ type: "GET_BACKEND_URL" }, (response) => {
    if (chrome.runtime.lastError || !response) {
      status.textContent = "Unable to load extension settings.";
      status.className = "status error";
      // clear diagnostics safely
      while (diagnosticsContainer.firstChild) diagnosticsContainer.removeChild(diagnosticsContainer.firstChild);
      return;
    }

    document.getElementById("backendBaseUrl").value = response.backendBaseUrl || "";
    document.getElementById("mirrorBackendBaseUrl").value = response.mirrorBackendBaseUrl || "";
    document.getElementById("wazuhBridgeUrl").value = response.wazuhBridgeUrl || "";
    document.getElementById("deviceName").value = response.deviceName || "";
    document.getElementById("userName").value = response.userName || "";
    renderDiagnostics(response.backendDiagnostics || {}, response.backendBaseUrl || "");
    status.textContent = "";
    status.className = "status";
  });
}

function renderDiagnostics(diagnostics, backendBaseUrl) {
  const container = document.getElementById("backendDiagnostics");
  const rows = [
    ["Configured Backend", backendBaseUrl || "not set"],
    ["Health", diagnostics.lastHealthStatus || "unknown"],
    ["Reachable Backend", diagnostics.lastReachableBackendBaseUrl || "unknown"],
    ["HTTP Status", diagnostics.lastHealthHttpStatus ?? "unknown"],
    ["Pending Queue", diagnostics.pendingTelemetryCount ?? 0],
    ["Last Failed Endpoint", diagnostics.lastFailedEndpointUrl || "none"],
    ["Last Error", diagnostics.lastError || "none"],
    ["Updated", diagnostics.updatedAt || "unknown"]
  ];

  // Clear previous content
  while (container.firstChild) container.removeChild(container.firstChild);

  const title = document.createElement("h3");
  title.textContent = "Backend Diagnostics";
  container.appendChild(title);

  rows.forEach(([label, value]) => {
    const row = document.createElement("div");
    const strong = document.createElement("strong");
    strong.textContent = `${label}: `;
    row.appendChild(strong);
    const text = document.createTextNode(String(value));
    row.appendChild(text);
    container.appendChild(row);
  });
}

async function saveSettings() {
  const backendBaseUrl = document.getElementById("backendBaseUrl").value.trim();
  const mirrorBackendBaseUrl = document.getElementById("mirrorBackendBaseUrl").value.trim();
  const wazuhBridgeUrl = document.getElementById("wazuhBridgeUrl").value.trim();
  const deviceName = document.getElementById("deviceName").value.trim();
  const userName = document.getElementById("userName").value.trim();
  const status = document.getElementById("settingsStatus");

  chrome.runtime.sendMessage(
    {
      type: "SAVE_SETTINGS",
      backendBaseUrl,
      mirrorBackendBaseUrl,
      wazuhBridgeUrl,
      deviceName,
      userName
    },
    (response) => {
      if (chrome.runtime.lastError || !response || response.status !== "success") {
        status.textContent = response?.message || "Failed to save settings.";
        status.className = "status error";
        return;
      }

      status.textContent = "Settings saved. Reload the active page to test telemetry.";
      status.className = "status success";
    }
  );
}

async function loadTelemetry() {
  const result = await chrome.storage.local.get(["telemetryLogs"]);
  const logs = result.telemetryLogs || [];
  const container = document.getElementById("telemetryList");

  // Clear previous content
  while (container.firstChild) container.removeChild(container.firstChild);

  if (logs.length === 0) {
    const p = document.createElement("p");
    p.textContent = "No telemetry entries yet.";
    container.appendChild(p);
    return;
  }

  logs.forEach((log) => {
    const div = document.createElement("div");
    div.className = "entry";

    const addRow = (label, value) => {
      const row = document.createElement("div");
      const strong = document.createElement("strong");
      strong.textContent = `${label}: `;
      row.appendChild(strong);
      row.appendChild(document.createTextNode(String(value || "")));
      div.appendChild(row);
    };

    addRow("Time", log.time);
    addRow("Type", log.event_type);
    addRow("URL", log.url);
    addRow("Severity", log.severity);
    addRow("Risk Score", log.risk_score);
    addRow("Action", log.action);
    addRow("Event ID", log.event_id);
    addRow("Correlation ID", log.correlation_id);
    addRow("Incident ID", log.incident_id);
    addRow("Status", log.status);

    const hr = document.createElement("hr");
    div.appendChild(hr);

    container.appendChild(div);
  });
}

document.getElementById("refreshBtn").addEventListener("click", loadTelemetry);
document.getElementById("saveSettingsBtn").addEventListener("click", saveSettings);

document.getElementById("clearBtn").addEventListener("click", async () => {
  await chrome.storage.local.set({ telemetryLogs: [] });
  loadTelemetry();
});

loadSettings();
loadTelemetry();
