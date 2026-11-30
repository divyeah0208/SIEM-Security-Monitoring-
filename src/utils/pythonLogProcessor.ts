import { RawLogEvent, SeverityLevel } from '../types/siem';

export const PYTHON_LOG_PROCESSOR_SCRIPT = `#!/usr/bin/env python3
"""
SIEM Log Processing & Splunk HEC Normalization Pipeline
Project: Design and Implementation of a SIEM-Based Security Monitoring and Threat Detection Lab
Supports: Windows Security Event Logs (CSV/Key-Value/EVTX JSON) & Linux auth.log / auditd
"""

import json
import os
import re
import time
import urllib.request
import urllib.error
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List

SPLUNK_HEC_URL = "https://10.10.10.50:8088/services/collector/event"
SPLUNK_HEC_TOKEN = os.environ.get("SPLUNK_HEC_TOKEN", "")

MITRE_MAP = {
    "4625": ("T1110.001", "Credential Access", "Medium"),
    "4624": ("T1078", "Initial Access", "Info"),
    "4688": ("T1059.001", "Execution", "High"),
    "4720": ("T1136.001", "Persistence", "High"),
    "4732": ("T1098", "Privilege Escalation", "Critical"),
    "1102": ("T1070.001", "Defense Evasion", "Critical"),
    "SSHD_FAIL": ("T1110.001", "Credential Access", "Medium"),
    "SSHD_OK": ("T1078", "Initial Access", "Info"),
    "SUDO_EXEC": ("T1548.003", "Privilege Escalation", "High"),
    "CRON_PERSIST": ("T1053.003", "Persistence", "Critical"),
}

WIN_REGEX = re.compile(
    r"(?P<ts>\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z)\\s+(?P<host>\\S+)\\s+.*?EventCode=(?P<code>\\d+)"
)
LINUX_SSH_FAIL_RE = re.compile(
    r"^(?P<mon>\\w+\\s+\\d+\\s+\\d{2}:\\d{2}:\\d{2})\\s+(?P<host>\\S+)\\s+sshd\\[\\d+\\]:\\s+Failed password for (?:invalid user )?(?P<user>\\S+) from (?P<src_ip>\\d+\\.\\d+\\.\\d+\\.\\d+)"
)
LINUX_SSH_OK_RE = re.compile(
    r"^(?P<mon>\\w+\\s+\\d+\\s+\\d{2}:\\d{2}:\\d{2})\\s+(?P<host>\\S+)\\s+sshd\\[\\d+\\]:\\s+Accepted (?:password|publickey) for (?P<user>\\S+) from (?P<src_ip>\\d+\\.\\d+\\.\\d+\\.\\d+)"
)
LINUX_SUDO_RE = re.compile(
    r"^(?P<mon>\\w+\\s+\\d+\\s+\\d{2}:\\d{2}:\\d{2})\\s+(?P<host>\\S+)\\s+sudo:\\s+(?P<user>\\S+)\\s+:.*?USER=(?P<target_user>\\S+)\\s+;\\s+COMMAND=(?P<cmd>.+)$"
)


def extract_kv(raw_line: str, key: str, default: str = "unknown") -> str:
    match = re.search(rf"{key}=(?:\"([^\"]+)\"|(\\S+))", raw_line)
    if not match:
        return default
    return match.group(1) or match.group(2) or default


def normalize_log_line(raw_line: str) -> Optional[Dict[str, Any]]:
    line = raw_line.strip()
    if not line:
        return None

    # 1. Windows Security Event Log Parsing
    win_match = WIN_REGEX.search(line)
    if win_match:
        code = win_match.group("code")
        user = extract_kv(line, "AccountName", extract_kv(line, "TargetUserName", extract_kv(line, "SubjectUserName")))
        src_ip = extract_kv(line, "SourceNetworkAddress", "127.0.0.1")
        cmd = extract_kv(line, "CommandLine", "")
        mitre_id, tactic, severity = MITRE_MAP.get(code, ("", "", "Info"))

        if code == "4688" and ("EncodedCommand" in line or "-Enc" in line):
            severity = "Critical"

        return {
            "time": int(time.time()),
            "host": win_match.group("host"),
            "index": "win_security",
            "sourcetype": "WinEventLog:Security",
            "event": {
                "timestamp": win_match.group("ts"),
                "event_code": code,
                "user": user,
                "src_ip": src_ip,
                "command_line": cmd,
                "mitre_attack_id": mitre_id,
                "mitre_tactic": tactic,
                "severity": severity,
                "raw": line,
            },
        }

    # 2. Linux SSH Failure
    ssh_fail = LINUX_SSH_FAIL_RE.search(line)
    if ssh_fail:
        mitre_id, tactic, severity = MITRE_MAP["SSHD_FAIL"]
        return {
            "time": int(time.time()),
            "host": ssh_fail.group("host"),
            "index": "linux_auth",
            "sourcetype": "linux_secure",
            "event": {
                "timestamp": ssh_fail.group("mon"),
                "event_code": "SSHD_FAIL",
                "user": ssh_fail.group("user"),
                "src_ip": ssh_fail.group("src_ip"),
                "mitre_attack_id": mitre_id,
                "mitre_tactic": tactic,
                "severity": severity,
                "raw": line,
            },
        }

    # 3. Linux SSH Success
    ssh_ok = LINUX_SSH_OK_RE.search(line)
    if ssh_ok:
        mitre_id, tactic, severity = MITRE_MAP["SSHD_OK"]
        return {
            "time": int(time.time()),
            "host": ssh_ok.group("host"),
            "index": "linux_auth",
            "sourcetype": "linux_secure",
            "event": {
                "timestamp": ssh_ok.group("mon"),
                "event_code": "SSHD_OK",
                "user": ssh_ok.group("user"),
                "src_ip": ssh_ok.group("src_ip"),
                "mitre_attack_id": mitre_id,
                "mitre_tactic": tactic,
                "severity": "High" if "Accepted password" in line else severity,
                "raw": line,
            },
        }

    # 4. Linux Sudo Privilege Escalation
    sudo_match = LINUX_SUDO_RE.search(line)
    if sudo_match:
        mitre_id, tactic, severity = MITRE_MAP["SUDO_EXEC"]
        return {
            "time": int(time.time()),
            "host": sudo_match.group("host"),
            "index": "linux_auth",
            "sourcetype": "linux_secure",
            "event": {
                "timestamp": sudo_match.group("mon"),
                "event_code": "SUDO_EXEC",
                "user": sudo_match.group("user"),
                "target_user": sudo_match.group("target_user"),
                "command_line": sudo_match.group("cmd").strip(),
                "mitre_attack_id": mitre_id,
                "mitre_tactic": tactic,
                "severity": severity,
                "raw": line,
            },
        }

    return None


def ship_to_splunk_hec(events: List[Dict[str, Any]]) -> None:
    if not events:
        return
    payload = "\\n".join(json.dumps(e) for e in events).encode("utf-8")
    req = urllib.request.Request(
        SPLUNK_HEC_URL,
        data=payload,
        headers={
            "Authorization": f"Splunk {SPLUNK_HEC_TOKEN}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            print(f"[HEC] Shipped {len(events)} normalized events -> HTTP {resp.status}")
    except urllib.error.URLError as exc:
        print(f"[HEC ERROR] Failed to reach Splunk collector: {exc}")


if __name__ == "__main__":
    sample_logs = [
        "2026-11-27T09:12:02Z DC01.lab.local Microsoft-Windows-Security-Auditing: EventCode=4625 LogonType=10 AccountName=svc_backup SourceNetworkAddress=185.220.101.42",
        "Nov 27 09:40:03 linux-web01 sshd[5821]: Failed password for root from 198.51.100.77 port 44102 ssh2",
    ]
    normalized = [e for e in (normalize_log_line(l) for l in sample_logs) if e]
    print(json.dumps(normalized, indent=2))
`;

export interface ParsedPreviewResult {
  matchedRule: string;
  extractedFields: Record<string, string>;
  hecPayload: Record<string, unknown>;
  normalizedEvent: RawLogEvent;
}

function extractKv(raw: string, key: string, fallback = 'unknown'): string {
  const regex = new RegExp(`${key}=(?:"([^"]+)"|(\\S+))`);
  const m = raw.match(regex);
  if (!m) return fallback;
  return m[1] || m[2] || fallback;
}

export function parseRawLogLine(rawInput: string, indexHint = 9000): ParsedPreviewResult {
  const line = rawInput.trim();
  const now = new Date();
  const pad = (n: number) => String(n).padStart(2, '0');
  const nowTs = `${now.getUTCFullYear()}-${pad(now.getUTCMonth() + 1)}-${pad(now.getUTCDate())} ${pad(
    now.getUTCHours()
  )}:${pad(now.getUTCMinutes())}:${pad(now.getUTCSeconds())}`;

  // 1. Windows Security Event Log
  const winMatch = line.match(/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)\s+(\S+)\s+.*?EventCode=(\d+)/);
  if (winMatch) {
    const [, tsRaw, host, code] = winMatch;
    const user = extractKv(
      line,
      'AccountName',
      extractKv(line, 'TargetUserName', extractKv(line, 'SubjectUserName', 'unknown'))
    );
    const srcIp = extractKv(line, 'SourceNetworkAddress', '127.0.0.1');
    const logonType = extractKv(line, 'LogonType', '');
    const cmdLine = extractKv(line, 'CommandLine', '');
    const procName = extractKv(line, 'NewProcessName', '');

    let action = `Windows Event ${code}`;
    let severity: SeverityLevel = 'Info';
    let status: RawLogEvent['status'] = 'Success';
    let mitreId: string | undefined;
    let mitreTactic: string | undefined;

    if (code === '4625') {
      action = 'Failed Logon';
      severity = 'Medium';
      status = 'Failure';
      mitreId = 'T1110.001';
      mitreTactic = 'Credential Access';
    } else if (code === '4624') {
      action = 'Logon Success';
      severity = logonType === '10' ? 'Medium' : 'Info';
      mitreId = 'T1078';
      mitreTactic = 'Initial Access';
    } else if (code === '4688') {
      action = 'Process Creation';
      const isSuspicious = /EncodedCommand|-Enc|-W Hidden/i.test(line);
      severity = isSuspicious ? 'Critical' : 'Low';
      mitreId = isSuspicious ? 'T1059.001' : undefined;
      mitreTactic = isSuspicious ? 'Execution' : undefined;
    } else if (code === '4720') {
      action = 'Local User Account Created';
      severity = 'High';
      mitreId = 'T1136.001';
      mitreTactic = 'Persistence';
    } else if (code === '4732') {
      action = 'Added to Administrators Group';
      severity = 'Critical';
      mitreId = 'T1098';
      mitreTactic = 'Privilege Escalation';
    } else if (code === '1102') {
      action = 'Security Audit Log Cleared';
      severity = 'Critical';
      status = 'Cleared';
      mitreId = 'T1070.001';
      mitreTactic = 'Defense Evasion';
    }

    const displayTs = tsRaw.replace('T', ' ').replace('Z', '');
    const normalizedEvent: RawLogEvent = {
      id: `evt-py-${indexHint}`,
      timestamp: displayTs,
      epochMs: new Date(tsRaw).getTime() || now.getTime(),
      host,
      os: host.toLowerCase().includes('dc') ? 'Windows Server 2022' : 'Windows 11 Lab-WS01',
      source: 'windows_security',
      index: 'win_security',
      sourcetype: 'WinEventLog:Security',
      eventCode: code,
      action,
      user,
      srcIp,
      logonType: logonType || undefined,
      processName: procName || undefined,
      commandLine: cmdLine || undefined,
      status,
      severity,
      mitreId,
      mitreTactic,
      scenarioTag: 'Python Pipeline Ingest',
      rawLine: line,
    };

    return {
      matchedRule: 'WIN_REGEX (Microsoft-Windows-Security-Auditing)',
      extractedFields: {
        timestamp: tsRaw,
        host,
        EventCode: code,
        user,
        src_ip: srcIp,
        mitre_id: mitreId ?? 'None',
        severity,
      },
      hecPayload: {
        time: Math.floor(normalizedEvent.epochMs / 1000),
        host,
        index: 'win_security',
        sourcetype: 'WinEventLog:Security',
        event: {
          event_code: code,
          action,
          user,
          src_ip: srcIp,
          command_line: cmdLine || undefined,
          mitre_attack_id: mitreId ?? null,
          mitre_tactic: mitreTactic ?? null,
          severity,
        },
      },
      normalizedEvent,
    };
  }

  // 2. Linux SSH Failed Password
  const sshFail = line.match(
    /^(\w+\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+sshd\[\d+\]:\s+Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)/
  );
  if (sshFail) {
    const [, syslogTs, host, user, srcIp] = sshFail;
    const normalizedEvent: RawLogEvent = {
      id: `evt-py-${indexHint}`,
      timestamp: nowTs,
      epochMs: now.getTime(),
      host: host.includes('.') ? host : `${host}.lab.local`,
      os: 'Ubuntu 22.04 LTS',
      source: 'linux_auth',
      index: 'linux_auth',
      sourcetype: 'linux_secure',
      eventCode: 'SSHD_FAIL',
      action: 'SSH Failed Password',
      user,
      srcIp,
      status: 'Failure',
      severity: 'Medium',
      mitreId: 'T1110.001',
      mitreTactic: 'Credential Access',
      scenarioTag: 'Python Pipeline Ingest',
      rawLine: line,
    };
    return {
      matchedRule: 'LINUX_SSH_FAIL_RE (/var/log/auth.log)',
      extractedFields: {
        syslog_ts: syslogTs,
        host,
        event_code: 'SSHD_FAIL',
        user,
        src_ip: srcIp,
        mitre_id: 'T1110.001',
        severity: 'Medium',
      },
      hecPayload: {
        time: Math.floor(now.getTime() / 1000),
        host,
        index: 'linux_auth',
        sourcetype: 'linux_secure',
        event: normalizedEvent,
      },
      normalizedEvent,
    };
  }

  // 3. Linux SSH Accepted
  const sshOk = line.match(
    /^(\w+\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+sshd\[\d+\]:\s+Accepted (password|publickey) for (\S+) from (\d+\.\d+\.\d+\.\d+)/
  );
  if (sshOk) {
    const [, syslogTs, host, method, user, srcIp] = sshOk;
    const isPassword = method === 'password';
    const normalizedEvent: RawLogEvent = {
      id: `evt-py-${indexHint}`,
      timestamp: nowTs,
      epochMs: now.getTime(),
      host: host.includes('.') ? host : `${host}.lab.local`,
      os: 'Ubuntu 22.04 LTS',
      source: 'linux_auth',
      index: 'linux_auth',
      sourcetype: 'linux_secure',
      eventCode: 'SSHD_OK',
      action: isPassword ? 'SSH Password Accepted' : 'SSH Publickey Accepted',
      user,
      srcIp,
      status: 'Success',
      severity: isPassword ? 'High' : 'Info',
      mitreId: 'T1078',
      mitreTactic: 'Initial Access',
      scenarioTag: 'Python Pipeline Ingest',
      rawLine: line,
    };
    return {
      matchedRule: 'LINUX_SSH_OK_RE (/var/log/auth.log)',
      extractedFields: {
        syslog_ts: syslogTs,
        host,
        auth_method: method,
        user,
        src_ip: srcIp,
        mitre_id: 'T1078',
        severity: normalizedEvent.severity,
      },
      hecPayload: {
        time: Math.floor(now.getTime() / 1000),
        host,
        index: 'linux_auth',
        sourcetype: 'linux_secure',
        event: normalizedEvent,
      },
      normalizedEvent,
    };
  }

  // 4. Linux Sudo
  const sudoMatch = line.match(
    /^(\w+\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+sudo:\s+(\S+)\s+:.*?USER=(\S+)\s+;\s+COMMAND=(.+)$/
  );
  if (sudoMatch) {
    const [, syslogTs, host, user, targetUser, cmd] = sudoMatch;
    const normalizedEvent: RawLogEvent = {
      id: `evt-py-${indexHint}`,
      timestamp: nowTs,
      epochMs: now.getTime(),
      host: host.includes('.') ? host : `${host}.lab.local`,
      os: 'Ubuntu 22.04 LTS',
      source: 'linux_auth',
      index: 'linux_auth',
      sourcetype: 'linux_secure',
      eventCode: 'SUDO_EXEC',
      action: `Sudo Command (${targetUser})`,
      user,
      srcIp: '127.0.0.1',
      commandLine: cmd.trim(),
      status: 'Success',
      severity: 'High',
      mitreId: 'T1548.003',
      mitreTactic: 'Privilege Escalation',
      scenarioTag: 'Python Pipeline Ingest',
      rawLine: line,
    };
    return {
      matchedRule: 'LINUX_SUDO_RE (/var/log/auth.log)',
      extractedFields: {
        syslog_ts: syslogTs,
        host,
        event_code: 'SUDO_EXEC',
        user,
        target_user: targetUser,
        command: cmd.trim(),
        mitre_id: 'T1548.003',
      },
      hecPayload: {
        time: Math.floor(now.getTime() / 1000),
        host,
        index: 'linux_auth',
        sourcetype: 'linux_secure',
        event: normalizedEvent,
      },
      normalizedEvent,
    };
  }

  // Fallback generic syslog/event normalization
  const normalizedEvent: RawLogEvent = {
    id: `evt-py-${indexHint}`,
    timestamp: nowTs,
    epochMs: now.getTime(),
    host: 'linux-web01.lab.local',
    os: 'Ubuntu 22.04 LTS',
    source: 'linux_auth',
    index: 'linux_auth',
    sourcetype: 'linux_secure',
    eventCode: 'GENERIC_LOG',
    action: 'Custom Ingested Event',
    user: 'unknown',
    srcIp: '0.0.0.0',
    status: 'Warning',
    severity: 'Low',
    scenarioTag: 'Python Pipeline Ingest',
    rawLine: line,
  };
  return {
    matchedRule: 'FALLBACK_SYSLOG_PARSER',
    extractedFields: {
      event_code: 'GENERIC_LOG',
      severity: 'Low',
      note: 'Did not match strict Windows EVTX or SSH/Sudo regex; indexed as generic event.',
    },
    hecPayload: {
      time: Math.floor(now.getTime() / 1000),
      host: normalizedEvent.host,
      index: 'linux_auth',
      sourcetype: 'linux_secure',
      event: normalizedEvent,
    },
    normalizedEvent,
  };
}
