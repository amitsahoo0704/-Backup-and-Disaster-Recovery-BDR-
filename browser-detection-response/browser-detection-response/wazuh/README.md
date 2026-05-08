## Wazuh Bridge Setup

This bridge lets the browser extension on the Windows VM generate local JSON events that the Wazuh agent can forward to the Wazuh manager.

### 1. Run the local bridge on the VM

```powershell
python wazuh\wazuh_bridge.py
```

Default listener:

- `http://127.0.0.1:5501/wazuh-event`

Default output log:

- `C:\Users\Public\BDR\wazuh-browser-events.jsonl`

### 2. Configure the extension on the VM

Open the extension popup and set:

- `Backend Base URL`: `http://192.168.63.1:5000`
- `Kali Mirror URL`: `http://192.168.63.134:5000`
- `Wazuh Bridge URL`: `http://127.0.0.1:5501/wazuh-event`

### 3. Configure the Wazuh agent on the VM

Add the contents of `wazuh/ossec-agent-localfile.xml` into the agent's `ossec.conf`.

This tells the agent to monitor:

- `C:\Users\Public\BDR\wazuh-browser-events.jsonl`

### 4. Configure the Wazuh manager

Add the contents of `wazuh/local_rules.xml` into the manager's local rules file.

These rules alert on:

- suspicious browser events
- warn/alert/observe actions
- blocked malicious browser activity
- extension tamper events

### 5. Restart services

Restart:

- the local bridge process on the VM
- the Wazuh agent on the VM
- the Wazuh manager after adding rules

### 6. Test

Browse to a malicious or suspicious URL from the VM browser.

Expected flow:

1. Extension sends event to Windows backend.
2. Windows backend writes to `telemetry_log.json`.
3. Extension mirrors event to Kali.
4. Extension mirrors risky event to the local Wazuh bridge.
5. Wazuh agent reads `C:\Users\Public\BDR\wazuh-browser-events.jsonl`.
6. Wazuh manager raises an alert.
