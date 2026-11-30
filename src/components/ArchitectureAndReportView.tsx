import { Download, FolderGit2, Monitor, Server, Shield, Terminal } from 'lucide-react';
import { useMemo, useState } from 'react';
import {
  ArchitectureNode,
  DetectionRule,
  RawLogEvent,
  SecurityAlert,
} from '../types/siem';
import { PYTHON_LOG_PROCESSOR_SCRIPT } from '../utils/pythonLogProcessor';
import {
  buildFullTechnicalReport,
  buildGitHubReadme,
  buildSavedSearchesConf,
  downloadTextFile,
} from '../utils/reportExporter';

interface ArchitectureAndReportViewProps {
  nodes: ArchitectureNode[];
  events: RawLogEvent[];
  rules: DetectionRule[];
  alerts: SecurityAlert[];
}

const LIMITATIONS = [
  {
    title: '01. Telemetry Blind Spots Without Sysmon & PowerShell 4104',
    detail:
      'Standard Windows Security Event ID 4688 logs process creation command lines, but heavily obfuscated Base64 scripts, reflective DLL injection, and LSASS credential dumping require Sysmon (Event IDs 1, 3, 7, 10) and PowerShell Script Block Logging (4104).',
    improvement:
      'Deploy Sysmon using a modular community configuration (e.g., Olaf Hartong / SwiftOnSecurity) and enable Group Policy PowerShell Script Block Logging.',
  },
  {
    title: '02. Static Threshold Alert Fatigue & Slow-and-Low Evasion',
    detail:
      'Count-based rules such as count >= 5 over 5 minutes detect noisy brute-force bursts effectively, yet attackers executing slow password spraying (1 attempt per hour) bypass the window, while vulnerability scanners trigger false positives.',
    improvement:
      'Adopt Risk-Based Alerting (RBA) in Splunk to accumulate weighted risk scores per host/user over 24h windows and maintain scanner IP lookup whitelists.',
  },
  {
    title: '03. Single-Node Indexer & Plaintext Transport Risks',
    detail:
      'A single-instance lab Splunk server introduces a single point of failure for log retention, and unencrypted syslog (UDP/514) risks packet drop under burst loads or log spoofing.',
    improvement:
      'Enforce TLS mutual authentication on Splunk Universal Forwarders (TCP/9997) and HEC (TCP/8088), migrate Linux syslog to TCP/TLS, and cluster indexers in production.',
  },
  {
    title: '04. Cross-Host Timestamp & NTP Synchronization Drift',
    detail:
      'Correlating lateral movement between DC01 (Windows) and linux-web01 (Ubuntu) relies on millisecond-accurate event ordering; clock drift skews incident timelines.',
    improvement:
      'Enforce stratum-1/internal NTP synchronization across all domain controllers, workstations, Linux servers, and the Splunk indexer.',
  },
];

export function ArchitectureAndReportView({
  nodes,
  events,
  rules,
  alerts,
}: ArchitectureAndReportViewProps) {
  const [selectedNodeId, setSelectedNodeId] = useState<string>(nodes[0]?.id ?? 'win-endpoint');

  const selectedNode = useMemo(
    () => nodes.find((n) => n.id === selectedNodeId) ?? nodes[0],
    [nodes, selectedNodeId]
  );

  const nodeIcon = (id: string) => {
    if (id === 'win-endpoint') return <Monitor className="w-4 h-4" aria-hidden="true" />;
    if (id === 'linux-host') return <Server className="w-4 h-4" aria-hidden="true" />;
    if (id === 'python-processor') return <Terminal className="w-4 h-4" aria-hidden="true" />;
    return <Shield className="w-4 h-4" aria-hidden="true" />;
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Architecture, Technical Report &amp; Deliverables
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Interactive lab topology, Splunk configuration specs, limitations analysis, and downloadable project deliverables.
          </p>
        </div>

        <button
          type="button"
          onClick={() =>
            downloadTextFile(
              'SIEM_Threat_Detection_Lab_Report.md',
              buildFullTechnicalReport(events, rules, alerts)
            )
          }
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-slate-900 dark:bg-sky-600 rounded-lg hover:bg-slate-800 dark:hover:bg-sky-500 transition-colors whitespace-nowrap shrink-0"
        >
          <Download className="w-3.5 h-3.5" aria-hidden="true" />
          Download Full Technical Report (.md)
        </button>
      </div>

      {/* Interactive Architecture Diagram */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6">
        <div className="pb-4 border-b border-slate-100 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              SIEM Lab Architecture Diagram
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Click any architecture component below to inspect its telemetry protocols and Splunk configuration
            </p>
          </div>
          <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
            Data Flow: Endpoints → Processing → Splunk SIEM → SOC Triage
          </span>
        </div>

        {/* Interactive Node Topology */}
        <div className="mt-6 grid grid-cols-1 lg:grid-cols-12 gap-6 items-center">
          <div className="lg:col-span-7 overflow-x-auto">
            <div className="min-w-[540px] p-4 bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 rounded-lg">
              <div className="grid grid-cols-4 gap-4 items-center">
                {/* Column 1: Telemetry Sources */}
                <div className="space-y-4">
                  {nodes
                    .filter((n) => n.id === 'win-endpoint' || n.id === 'linux-host')
                    .map((n) => (
                      <button
                        key={n.id}
                        type="button"
                        onClick={() => setSelectedNodeId(n.id)}
                        className={`w-full text-left p-3 rounded-lg border transition-colors ${
                          selectedNodeId === n.id
                            ? 'border-sky-600 bg-white dark:bg-slate-900 ring-1 ring-sky-600'
                            : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:border-slate-300 dark:hover:border-slate-700'
                        }`}
                      >
                        <div className="flex items-center gap-2 text-sky-700 dark:text-sky-400">
                          {nodeIcon(n.id)}
                          <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                            {n.title}
                          </span>
                        </div>
                        <div className="mt-1 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                          {n.id === 'win-endpoint' ? 'EVTX · TCP/9997' : 'auth.log · auditd'}
                        </div>
                      </button>
                    ))}
                </div>

                {/* Column 2: Python Processor */}
                <div className="flex flex-col items-center">
                  <div className="text-[10px] font-mono text-slate-400 mb-2">
                    Regex + MITRE Enrich →
                  </div>
                  {nodes
                    .filter((n) => n.id === 'python-processor')
                    .map((n) => (
                      <button
                        key={n.id}
                        type="button"
                        onClick={() => setSelectedNodeId(n.id)}
                        className={`w-full text-left p-3 rounded-lg border transition-colors ${
                          selectedNodeId === n.id
                            ? 'border-sky-600 bg-white dark:bg-slate-900 ring-1 ring-sky-600'
                            : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:border-slate-300 dark:hover:border-slate-700'
                        }`}
                      >
                        <div className="flex items-center gap-2 text-teal-700 dark:text-teal-400">
                          {nodeIcon(n.id)}
                          <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                            {n.title}
                          </span>
                        </div>
                        <div className="mt-1 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                          log_processor.py
                        </div>
                      </button>
                    ))}
                </div>

                {/* Column 3: Splunk SIEM */}
                <div className="flex flex-col items-center">
                  <div className="text-[10px] font-mono text-slate-400 mb-2">
                    HEC TCP/8088 →
                  </div>
                  {nodes
                    .filter((n) => n.id === 'splunk-siem')
                    .map((n) => (
                      <button
                        key={n.id}
                        type="button"
                        onClick={() => setSelectedNodeId(n.id)}
                        className={`w-full text-left p-3.5 rounded-lg border transition-colors ${
                          selectedNodeId === n.id
                            ? 'border-sky-600 bg-white dark:bg-slate-900 ring-1 ring-sky-600'
                            : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:border-slate-300 dark:hover:border-slate-700'
                        }`}
                      >
                        <div className="flex items-center gap-2 text-amber-700 dark:text-amber-400">
                          {nodeIcon(n.id)}
                          <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                            {n.title}
                          </span>
                        </div>
                        <div className="mt-1 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                          SPL Rules &amp; Indexes
                        </div>
                      </button>
                    ))}
                </div>

                {/* Column 4: SOC Workbench */}
                <div className="flex flex-col items-center">
                  <div className="text-[10px] font-mono text-slate-400 mb-2">
                    Alerts &amp; Reports →
                  </div>
                  {nodes
                    .filter((n) => n.id === 'soc-workbench')
                    .map((n) => (
                      <button
                        key={n.id}
                        type="button"
                        onClick={() => setSelectedNodeId(n.id)}
                        className={`w-full text-left p-3 rounded-lg border transition-colors ${
                          selectedNodeId === n.id
                            ? 'border-sky-600 bg-white dark:bg-slate-900 ring-1 ring-sky-600'
                            : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:border-slate-300 dark:hover:border-slate-700'
                        }`}
                      >
                        <div className="flex items-center gap-2 text-red-700 dark:text-red-400">
                          {nodeIcon(n.id)}
                          <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                            {n.title}
                          </span>
                        </div>
                        <div className="mt-1 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                          Triage &amp; Docs
                        </div>
                      </button>
                    ))}
                </div>
              </div>
            </div>
          </div>

          {/* Node Inspector */}
          {selectedNode && (
            <div className="lg:col-span-5 space-y-3">
              <div className="text-xs text-slate-500 dark:text-slate-400">
                {selectedNode.role}
              </div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                {selectedNode.title}
              </h3>
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                {selectedNode.description}
              </p>

              <div className="grid grid-cols-2 gap-2 text-xs pt-1">
                <div>
                  <span className="text-slate-500 dark:text-slate-400 block">Host / Spec</span>
                  <span className="font-mono text-slate-900 dark:text-slate-100">
                    {selectedNode.hostSpec}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 dark:text-slate-400 block">Ports &amp; Protocol</span>
                  <span className="font-mono text-slate-900 dark:text-slate-100">
                    {selectedNode.ports}
                  </span>
                </div>
              </div>

              <div>
                <div className="text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  {selectedNode.configTitle}
                </div>
                <pre className="p-3 text-[11px] font-mono bg-slate-950 text-sky-200 rounded-lg overflow-x-auto">
                  {selectedNode.configSnippet}
                </pre>
              </div>
            </div>
          )}
        </div>
      </section>

      {/* Technical Report: Limitations & Recommended Improvements */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6">
        <div className="pb-4 border-b border-slate-100 dark:border-slate-800">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Technical Report: Lab Limitations &amp; Engineering Improvements
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Critical evaluation of telemetry blind spots, detection trade-offs, and production hardening roadmap
          </p>
        </div>

        <div className="mt-4 divide-y divide-slate-200 dark:divide-slate-800">
          {LIMITATIONS.map((item) => (
            <div key={item.title} className="py-4 first:pt-2 last:pb-1 grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {item.title}
                </h3>
                <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                  {item.detail}
                </p>
              </div>
              <div className="lg:pl-6 lg:border-l border-slate-100 dark:border-slate-800">
                <div className="text-xs font-semibold text-emerald-700 dark:text-emerald-400">
                  Recommended Improvement
                </div>
                <p className="mt-1.5 text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
                  {item.improvement}
                </p>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* GitHub Repository Blueprint & Deliverables Export */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6">
        <div className="pb-4 border-b border-slate-100 dark:border-slate-800 flex items-center gap-2">
          <FolderGit2 className="w-4 h-4 text-slate-600 dark:text-slate-400" aria-hidden="true" />
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            GitHub Repository Structure &amp; Deliverable Downloads
          </h2>
        </div>

        <div className="mt-4 grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
          <pre className="p-4 text-xs font-mono leading-relaxed bg-slate-950 text-slate-100 rounded-lg overflow-x-auto">
{`siem-threat-detection-lab/
├── README.md
├── architecture/
│   ├── lab-topology.md
│   └── splunk/
│       ├── inputs.conf
│       ├── props.conf
│       └── savedsearches.conf
├── python-processor/
│   └── log_processor.py
├── detections/
│   └── mitre_mapping.md
├── investigations/
│   ├── ALT-2026-001_rdp_bruteforce.md
│   ├── ALT-2026-002_powershell_escalation.md
│   ├── ALT-2026-003_audit_log_cleared.md
│   └── ALT-2026-004_linux_sudo_cron.md
└── docs/
    └── SIEM_Threat_Detection_Lab_Report.md`}
          </pre>

          <div className="space-y-3">
            <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              Export all project artifacts directly for your GitHub repository submission and final documentation package:
            </p>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <button
                type="button"
                onClick={() =>
                  downloadTextFile(
                    'SIEM_Threat_Detection_Lab_Report.md',
                    buildFullTechnicalReport(events, rules, alerts)
                  )
                }
                className="flex items-center justify-between px-3.5 py-2.5 text-xs font-medium text-slate-900 dark:text-slate-100 bg-slate-50 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-700 transition-colors"
              >
                <span>Technical Report (.md)</span>
                <Download className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
              </button>

              <button
                type="button"
                onClick={() =>
                  downloadTextFile(
                    'savedsearches.conf',
                    buildSavedSearchesConf(rules),
                    'text/plain'
                  )
                }
                className="flex items-center justify-between px-3.5 py-2.5 text-xs font-medium text-slate-900 dark:text-slate-100 bg-slate-50 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-700 transition-colors"
              >
                <span>Splunk Rules (.conf)</span>
                <Download className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
              </button>

              <button
                type="button"
                onClick={() =>
                  downloadTextFile(
                    'log_processor.py',
                    PYTHON_LOG_PROCESSOR_SCRIPT,
                    'text/x-python'
                  )
                }
                className="flex items-center justify-between px-3.5 py-2.5 text-xs font-medium text-slate-900 dark:text-slate-100 bg-slate-50 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-700 transition-colors"
              >
                <span>Python Pipeline (.py)</span>
                <Download className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
              </button>

              <button
                type="button"
                onClick={() => downloadTextFile('README.md', buildGitHubReadme())}
                className="flex items-center justify-between px-3.5 py-2.5 text-xs font-medium text-slate-900 dark:text-slate-100 bg-slate-50 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-700 transition-colors"
              >
                <span>GitHub README.md</span>
                <Download className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
              </button>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
