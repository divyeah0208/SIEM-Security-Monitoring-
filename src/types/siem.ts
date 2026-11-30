export type LogSource = 'windows_security' | 'linux_auth' | 'linux_auditd';

export type SeverityLevel = 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';

export type AlertStatus =
  | 'Open'
  | 'Investigating'
  | 'Escalated'
  | 'Resolved'
  | 'False Positive';

export type ScenarioType =
  | 'rdp_ssh_brute_force'
  | 'powershell_escalation'
  | 'linux_sudo_cron'
  | 'audit_log_tampering'
  | 'baseline_noise';

export interface RawLogEvent {
  id: string;
  timestamp: string; // ISO-like display string YYYY-MM-DD HH:mm:ss
  epochMs: number;
  host: string;
  os: 'Windows Server 2022' | 'Ubuntu 22.04 LTS' | 'Windows 11 Lab-WS01';
  source: LogSource;
  index: 'win_security' | 'linux_auth';
  sourcetype: 'WinEventLog:Security' | 'linux_secure' | 'linux:audit';
  eventCode: string; // e.g., "4625", "SSHD_FAIL", "SUDO_EXEC"
  action: string;
  user: string;
  srcIp: string;
  processName?: string;
  commandLine?: string;
  logonType?: string;
  status: 'Failure' | 'Success' | 'Warning' | 'Cleared';
  severity: SeverityLevel;
  mitreId?: string;
  mitreTactic?: string;
  scenarioTag: string;
  rawLine: string;
}

export interface DetectionRule {
  id: string;
  name: string;
  mitreId: string;
  mitreName: string;
  mitreTactic: string;
  severity: SeverityLevel;
  index: string;
  sourcetype: string;
  splQuery: string;
  schedule: string;
  thresholdCondition: string;
  description: string;
  falsePositiveNotes: string;
  remediationSteps: string[];
}

export interface SecurityAlert {
  id: string;
  ruleId: string;
  title: string;
  mitreId: string;
  mitreTactic: string;
  severity: SeverityLevel;
  status: AlertStatus;
  triggeredAt: string;
  host: string;
  targetUser: string;
  srcIp: string;
  hitCount: number;
  evidenceEventIds: string[];
  summary: string;
  analystNotes: string;
  rootCause: string;
  containmentSteps: string;
}

export interface MitreTechnique {
  id: string;
  name: string;
  tactic: string;
  description: string;
  observedInLab: boolean;
  logSources: string[];
  eventSignatures: string[];
  detectionRuleIds: string[];
  mitigation: string;
}

export interface ArchitectureNode {
  id: string;
  title: string;
  role: string;
  hostSpec: string;
  ports: string;
  protocols: string;
  description: string;
  configTitle: string;
  configSnippet: string;
}
