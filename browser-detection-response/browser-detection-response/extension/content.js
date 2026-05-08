console.log("BDR Content Script Running");

const pageData = {
  url: window.location.href,
  referrer: document.referrer,
  forms: document.forms.length,
  passwordFields: document.querySelectorAll("input[type='password']").length,
  iframes: document.querySelectorAll("iframe").length,
  externalScripts: 0,
  suspiciousInputs: 0
};

// Detect availability of certain APIs that could indicate risky behavior
pageData.hasWebAssembly = typeof window.WebAssembly !== 'undefined';
pageData.hasWebRTC = typeof window.RTCPeerConnection !== 'undefined' || typeof navigator.mediaDevices !== 'undefined';
pageData.hasWebUSB = typeof navigator !== 'undefined' && typeof navigator.usb !== 'undefined';

document.querySelectorAll("script[src]").forEach((script) => {
  try {
    const scriptHost = new URL(script.src).hostname;
    if (scriptHost && scriptHost !== window.location.hostname) {
      pageData.externalScripts++;
    }
  } catch {}
});

document.querySelectorAll("input").forEach((input) => {
  if (input.type === "hidden" || input.style.display === "none") {
    pageData.suspiciousInputs++;
  }
});

console.log("BDR Page signals:", pageData);

// Send a lightweight page signals telemetry event to the background service
try {
  chrome.runtime.sendMessage({ type: "PAGE_SIGNALS", payload: { ...pageData, timestamp: new Date().toISOString() } }, (resp) => {
    // no-op
  });
} catch (e) {}

// Detect credential-related form activity
document.querySelectorAll("form").forEach((form) => {
  form.addEventListener("submit", async function (event) {
    const hasPassword = form.querySelectorAll("input[type='password']").length > 0;
    const hasUsername =
      form.querySelector('input[type="email"], input[name*="user"], input[name*="login"], input[name*="email"]') !== null;

    if (!(hasPassword || hasUsername)) {
      return; // Not a credential-related submit
    }

    // Prevent default submission while we consult the backend
    try {
      event.preventDefault();
    } catch (e) {}

    console.log("BDR Credential-related form interaction detected (intercepted)");

    // Collect form data but redact sensitive patterns before sending
    const formEntries = [];
    try {
      const elements = Array.from(form.elements || []);
      for (const el of elements) {
        try {
          const name = el.name || el.id || el.type || "field";
          let value = el.value || "";
          // Redact obvious secrets: passwords, credit-card like, SSNs
          if (el.type === "password") {
            value = "[REDACTED_PASSWORD]";
          } else if (/\b\d{3}-?\d{2}-?\d{4}\b/.test(value)) {
            value = "[REDACTED_SSN]";
          } else if (/\b(?:\d[ -]*?){13,16}\b/.test(value)) {
            value = "[REDACTED_CC]";
          } else if (/api[_-]?key|secret|token/i.test(name + value)) {
            value = "[REDACTED_KEY]";
          } else if (value && value.length > 128) {
            value = value.slice(0, 128) + "...";
          }

          formEntries.push({ name, value });
        } catch (e) {}
      }
    } catch (e) {}

    // Helper to send message and await response
    const sendMessageAsync = (msg) =>
      new Promise((resolve) => {
        try {
          chrome.runtime.sendMessage(msg, (resp) => resolve(resp));
        } catch (err) {
          resolve(null);
        }
      });

    const response = await sendMessageAsync({
      type: "SUBMIT_FORM",
      payload: {
        form_data: formEntries,
        url: window.location.href,
        domain: window.location.hostname,
        page_title: document.title || "",
        referrer: document.referrer || "",
        browser_event: "form_submit",
        timestamp: new Date().toISOString()
      }
    });

    console.log("BDR Form analysis response:", response);

    try {
      if (response && response.decision_action === "BLOCK") {
        // Show blocking UI and do not submit (safe DOM operations)
        const blockContainer = document.createElement("div");
        Object.assign(blockContainer.style, { padding: "40px", fontFamily: "Segoe UI, Arial" });
        const h = document.createElement("h1");
        h.textContent = "Blocked by BDR";
        blockContainer.appendChild(h);
        const pp = document.createElement("p");
        pp.textContent = "Action taken by security policy.";
        blockContainer.appendChild(pp);
        // Remove all existing nodes safely, then attach our blocking UI
        while (document.documentElement.firstChild) {
          document.documentElement.removeChild(document.documentElement.firstChild);
        }
        document.documentElement.appendChild(blockContainer);
        return;
      }

      if (response && response.decision_action === "WARN") {
        const banner = document.createElement("div");
        banner.style = `position:fixed;top:0;left:0;right:0;background:#ffcc00;color:black;padding:12px;z-index:999999;text-align:center;font-weight:600;`;
        banner.innerText = "BDR Warning: This form may contain sensitive data. Please verify before submitting.";
        (document.body || document.documentElement).insertBefore(banner, (document.body || document.documentElement).firstChild);
        // Allow form submission to proceed after warning
        try {
          if (typeof form.submit === "function") {
            form.submit();
          }
        } catch (e) {
          // Fallback: dispatch native submit event
          try {
            form.dispatchEvent(new Event('submit', { cancelable: true }));
          } catch (e2) {}
        }
        return;
      }

      // Default: allow submission
      try {
        if (typeof form.submit === "function") {
          form.submit();
        }
      } catch (e) {
        try {
          form.dispatchEvent(new Event('submit', { cancelable: true }));
        } catch (e2) {}
      }
    } catch (e) {}
  });
});

function sendAlertEvent(eventType, severity, riskScore, reasons) {
  chrome.runtime.sendMessage({ type: "GET_BACKEND_URL" }, (response) => {
    if (!response || !response.eventUrl) {
      console.error("BDR No backend event URL available");
      return;
    }

    const payload = {
      event_type: severity === "critical" ? "tamper" : "suspicious_domain",
      url: window.location.href,
      domain: window.location.hostname,
      browser_event: eventType,
      reasons: reasons || [],
      risk_score: riskScore || 0,
      risk_level: (severity || "medium").toUpperCase(),
      severity: severity || "medium",
      device_name: "WIN10-TEST",
      user_name: "Amit",
      browser_name: "Chrome",
      extension_version: "2.0.0",
      timestamp: new Date().toISOString()
    };

    fetch(response.eventUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify(payload)
    })
      .then((res) => res.json())
      .then((data) => {
        console.log("BDR Alert event sent:", data);
      })
      .catch((err) => {
        console.error("BDR Error sending alert event:", err);
      });
  });
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "BLOCK_PAGE") {
    console.warn("BDR BLOCKING PAGE");

    sendAlertEvent(
      "BLOCK",
      message.data.severity || "critical",
      message.data.risk_score || 100,
      message.data.reasons || ["High risk URL detected"]
    );

    // Build a safe blocking UI without inserting untrusted HTML
    const container = document.createElement("div");
    Object.assign(container.style, {
      background: "#0b0f14",
      color: "white",
      height: "100vh",
      display: "flex",
      flexDirection: "column",
      justifyContent: "center",
      alignItems: "center",
      fontFamily: "Segoe UI, Arial",
      textAlign: "center",
      padding: "40px"
    });

    const h1 = document.createElement("h1");
    h1.style.color = "#ff4d4d";
    h1.textContent = "Access Blocked by BDR";
    container.appendChild(h1);

    const p = document.createElement("p");
    p.textContent = "This website has been identified as CRITICAL RISK.";
    container.appendChild(p);

    const reasonsWrap = document.createElement("div");
    reasonsWrap.style.marginTop = "20px";
    reasonsWrap.style.maxWidth = "700px";

    const reasonsH3 = document.createElement("h3");
    reasonsH3.textContent = "Detection Reasons:";
    reasonsWrap.appendChild(reasonsH3);

    const reasonsList = document.createElement("div");
    (message.data.reasons || []).forEach((r) => {
      const item = document.createElement("div");
      item.textContent = String(r);
      reasonsList.appendChild(item);
    });
    reasonsWrap.appendChild(reasonsList);
    container.appendChild(reasonsWrap);

    const footer = document.createElement("p");
    footer.style.marginTop = "30px";
    footer.style.color = "#9aa4af";
    footer.textContent = "Your browser session has been protected.";
    container.appendChild(footer);

    // Remove all existing nodes safely, then attach our blocking UI
    while (document.documentElement.firstChild) {
      document.documentElement.removeChild(document.documentElement.firstChild);
    }
    document.documentElement.appendChild(container);
  }

  if (message.type === "SHOW_WARNING") {
    console.warn("BDR Warning Issued");

    sendAlertEvent(
      "WARN",
      message.data.severity || "high",
      message.data.risk_score || 60,
      message.data.reasons || ["Suspicious URL detected"]
    );

    const banner = document.createElement("div");
    Object.assign(banner.style, {
      position: "fixed",
      top: "0",
      left: "0",
      right: "0",
      background: "#ffcc00",
      color: "black",
      padding: "12px",
      zIndex: 999999,
      textAlign: "center",
      fontWeight: 600,
      fontFamily: "Segoe UI, Arial",
      boxShadow: "0 2px 6px rgba(0,0,0,0.2)"
    });

    const bold = document.createElement("strong");
    bold.textContent = "BDR Warning:";
    banner.appendChild(bold);

    const msg = document.createElement("span");
    msg.style.marginLeft = "8px";
    msg.textContent = "This site shows suspicious behaviour → " + (message.data.reasons || []).join(", ");
    banner.appendChild(msg);

    if (document.body) {
      document.body.insertBefore(banner, document.body.firstChild);
    } else {
      document.documentElement.insertBefore(banner, document.documentElement.firstChild);
    }
  }

  sendResponse({ status: "ok" });
  return true;
});
