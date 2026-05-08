# SOAR Playbook Example — BDR High-Confidence Phishing

Overview:
- Trigger: Incoming webhook from BDR with `event_type=form_submit` and `risk_score > 0.9`.

Playbook steps:
1. Ingest webhook payload and create incident in SOAR with `event_id` and `correlation_id`.
2. Enrich incident:
   - Query IdP for `user_name` attributes (email, role, last_login, MFA status).
   - Lookup `app_domain` in SaaS inventory to determine `is_sanctioned` and owner.
3. Prioritize: set severity = HIGH if `risk_score > 0.9` and `is_sanctioned=false`.
4. Automated containment actions (conditional):
   - If user is high-risk or `credential_submission` detected: trigger IdP session revoke or require immediate MFA reset.
   - If URL is confirmed malicious: push block to web proxy/secure web gateway and create EDR command (via `/edr/command`) to isolate device.
5. Notifications & Case Management:
   - Create ticket in ITSM with attachments (sanitized logs).
   - Send alert to security ops Slack/email with triage link.
6. Human validation step:
   - Assign to analyst with playbook checklist (validate domain, confirm phishing template, escalate if targeted).
7. Remediation and closure:
   - If verified malicious, mark incident resolved and add `app_domain` to blocklist.
   - If false positive, annotate rules and reduce sensitivity or update ML training dataset.

Notes:
- Always pass only redacted logs to external systems.
- Throttle automated actions to avoid repetitive blocking for the same `user_name` within a short window.
- Maintain audit trail: store SOAR actions with `edr_command_id` and `correlation_id` for post-incident review.
