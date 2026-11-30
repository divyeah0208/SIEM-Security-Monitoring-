import { DetectionRule, RawLogEvent, SecurityAlert } from '../types/siem';

export function downloadTextFile(filename: string, content: string, mime = 'text/markdown'): void {
  const blob = new Blob([content], { type: `${mime};charset=utf-8` });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export function buildSavedSearchesConf(rules: DetectionRule[]): string {
  return rules
    .map(
      (r) => `[${r.name.replace(/[^a-zA-Z0-9]+/g, '_')}]
description = ${r.description}
search = ${r.splQuery}
cron_schedule = */5 * * * *
enableSched = 1
alert.severity = ${r.severity === 'Critical' ? 5 : r.severity === 'High' ? 4 : 3}
alert.track = 1
# MITRE ATT&CK: ${r.mitreId} (${r.mitreTactic})`
    )
    .join('\n\n');
}

export function buildIncidentMarkdown(alert: SecurityAlert, events: RawLogEvent[]): string {
  const correlated = events.filter((e) => alert.evidenceEventIds.includes(e.id));
  const eventLines = correlated
    .map(
      (e) =>
        `- **${e.timestamp}** | \`${e.host}\` | Event \`${e.eventCode}\` | User: \`${e.user}\` | Src: \`${e.srcIp}\` | ${e.action}\n  \`${e.rawLine}\``
    )
    .join('\n');

  return `# Incident Investigation Report: ${alert.id}

- **Alert Title**: ${alert.title}
- **Severity**: ${alert.severity}
- **Status**: ${alert.status}
- **Triggered At**: ${alert.triggeredAt}
- **Target Host**: ${alert.host}
- **Target Account**: ${alert.targetUser}
- **Source IP**: ${alert.srcIp}
- **MITRE ATT&CK**: ${alert.mitreId} (${alert.mitreTactic})

## 1. Executive Summary
${alert.summary}

## 2. Correlated Telemetry Evidence (${correlated.length} Events)
${eventLines || '_No raw events attached._'}

## 3. Analyst Triage Notes
${alert.analystNotes}

## 4. Root Cause Analysis
${alert.rootCause}

## 5. Containment & Remediation Actions
${alert.containmentSteps}
`;
}

export function buildFullTechnicalReport(
  events: RawLogEvent[],
  rules: DetectionRule[],
  alerts: SecurityAlert[]
): string {
  const winCount = events.filter((e) => e.index === 'win_security').length;
  const linuxCount = events.filter((e) => e.index === 'linux_auth').length;
  const criticalAlerts = alerts.filter((a) => a.severity === 'Critical').length;

  return `# Design and Implementation of a SIEM-Based Security Monitoring and Threat Detection Lab

**Date**: 2026-11-27  
**Environment**: Splunk Enterprise 9.x, Windows Server 2022 (DC01), Windows 11 (WIN-WS01), Ubuntu 22.04 LTS (linux-web01), Python 3.11

---

## 1. Objective & Lab Scope
This project implements a controlled Security Information and Event Management (SIEM) monitoring lab centered on Splunk Enterprise. Heterogeneous telemetry from Windows Security Event Logs and Linux authentication/audit logs is normalized via Python, indexed into Splunk, queried with SPL detection rules, mapped to MITRE ATT&CK techniques, and triaged through structured SOC investigation workflows.

### Lab Dataset Summary
- **Total Indexed Events**: ${events.length}
- **Windows Security Events (\`win_security\`)**: ${winCount}
- **Linux Auth & Auditd Events (\`linux_auth\`)**: ${linuxCount}
- **Active Detection Rules**: ${rules.length}
- **Triggered Security Alerts**: ${alerts.length} (${criticalAlerts} Critical)

---

## 2. Architecture & Telemetry Pipeline
1. **Windows Endpoints (DC01, WIN-WS01)**: Audit Policy configured for Logon/Logoff (4624/4625), Process Creation with Command-Line Auditing (4688), Account Management (4720/4732), and Audit Log Clearing (1102). Shipped via Splunk Universal Forwarder over TCP/9997.
2. **Linux Server (linux-web01)**: \`/var/log/auth.log\` (SSH & sudo) and \`/var/log/audit/audit.log\` (\`auditd\` EXECVE syscall tracing) collected via Splunk UF / rsyslog.
3. **Python Normalization Engine (\`log_processor.py\`)**: Extracts key-value pairs and syslog entities via compiled regex, enriches records with MITRE ATT&CK technique IDs, and formats Splunk HTTP Event Collector (HEC) JSON batches.
4. **Splunk Indexer & Search Head**: Segregates logs into \`win_security\` and \`linux_auth\` indexes, runs scheduled SPL searches every 1–5 minutes, and drives SOC dashboards.

---

## 3. Detection Rules Implemented (SPL)
${rules
  .map(
    (r, idx) => `### 3.${idx + 1} ${r.name}
- **MITRE ATT&CK**: ${r.mitreId} — ${r.mitreName} (${r.mitreTactic})
- **Severity**: ${r.severity} | **Schedule**: ${r.schedule}
- **Threshold**: ${r.thresholdCondition}
\`\`\`spl
${r.splQuery}
\`\`\`
- **False Positive Tuning**: ${r.falsePositiveNotes}`
  )
  .join('\n\n')}

---

## 4. Investigation Findings Summary
${alerts
  .map(
    (a) => `### ${a.id}: ${a.title}
- **Status**: ${a.status} | **Severity**: ${a.severity} | **MITRE**: ${a.mitreId} (${a.mitreTactic})
- **Summary**: ${a.summary}
- **Root Cause**: ${a.rootCause}
- **Containment**: ${a.containmentSteps}`
  )
  .join('\n\n')}

---

## 5. Limitations & Engineering Constraints
1. **Lack of Sysmon & PowerShell Script Block Telemetry**: Baseline Windows Event ID 4688 captures process launch command lines, but heavily obfuscated or in-memory .NET payloads require Sysmon (Event IDs 1, 3, 7, 10) and PowerShell Event ID 4104 for full visibility.
2. **Static Threshold Alert Fatigue**: Count-based rules (\`count >= 5\`) can miss slow-and-low password spraying distributed across 24 hours or generate noise during legitimate vulnerability scans.
3. **Single-Node Splunk Storage & Unencrypted Lab Transport**: A single-instance lab indexer lacks indexer clustering/replication, and plaintext syslog UDP/514 is vulnerable to packet loss or spoofing without TLS.
4. **NTP Time Drift Across Hosts**: Asynchronous clock drift between Windows DC01 and Ubuntu hosts can skew cross-host attack timeline correlation.

---

## 6. Recommended Improvements
1. **Deploy Sysmon with SwiftOnSecurity/Olaf Hartong Modular Config** to monitor DLL loads, network connections per process, and LSASS memory access (T1003).
2. **Enforce TLS Mutual Authentication on Splunk HEC & Forwarders** (TCP/8088 & TCP/9997) and configure strict NTP synchronization across all endpoints.
3. **Introduce Lookup-Based Whitelisting & Risk-Based Alerting (RBA)** to weight cumulative MITRE tactic scores per entity rather than firing isolated low-context alerts.
4. **Integrate SOAR Playbooks** (e.g., Splunk SOAR / Python webhook responder) to automatically quarantine compromised accounts or block external C2 IPs at the perimeter firewall.
`;
}

export function buildGitHubReadme(): string {
  return `# SIEM-Based Security Monitoring and Threat Detection Lab

Practical implementation of a Splunk-centered Security Operations Center (SOC) monitoring lab integrating Windows Security Event Logs, Linux \`auth.log\` / \`auditd\` telemetry, Python log normalization, SPL threat detection rules, and MITRE ATT&CK mapping.

## Repository Structure

\`\`\`text
siem-threat-detection-lab/
├── README.md
├── architecture/
│   ├── lab-topology.md
│   └── splunk/
│       ├── inputs.conf
│       ├── props.conf
│       └── savedsearches.conf
├── python-processor/
│   ├── log_processor.py
│   └── requirements.txt
├── sample-logs/
│   ├── windows_security_events.log
│   └── linux_auth_audit.log
├── detections/
│   └── mitre_mapping.md
├── investigations/
│   ├── ALT-2026-001_rdp_bruteforce.md
│   ├── ALT-2026-002_powershell_escalation.md
│   ├── ALT-2026-003_audit_log_cleared.md
│   └── ALT-2026-004_linux_sudo_cron.md
└── docs/
    └── final_technical_report.md
\`\`\`

## Quick Start
1. Deploy Splunk Enterprise and create indexes \`win_security\` and \`linux_auth\`.
2. Configure Splunk Universal Forwarders using \`architecture/splunk/inputs.conf\`.
3. Run \`python3 python-processor/log_processor.py\` with \`SPLUNK_HEC_TOKEN\` exported to normalize and forward raw logs.
4. Import \`architecture/splunk/savedsearches.conf\` to enable scheduled MITRE-mapped alerts.
`;
}
