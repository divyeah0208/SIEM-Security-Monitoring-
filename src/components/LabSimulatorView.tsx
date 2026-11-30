import { Play, Plus, RotateCcw, Search, Terminal } from 'lucide-react';
import { useMemo, useState } from 'react';
import { RawLogEvent, ScenarioType } from '../types/siem';
import { SeverityText } from './SeverityText';

interface LabSimulatorViewProps {
  events: RawLogEvent[];
  onSimulateScenario: (scenario: ScenarioType) => void;
  onInjectCustomRawLog: (rawLine: string) => void;
  onResetLab: () => void;
}

const SCENARIOS: {
  id: ScenarioType;
  label: string;
  target: string;
  mitre: string;
  summary: string;
}[] = [
  {
    id: 'rdp_ssh_brute_force',
    label: 'RDP Brute Force & Compromise',
    target: 'DC01.lab.local · Windows Security',
    mitre: 'T1110.001 / T1078',
    summary: 'Fires 5 failed Event ID 4625 RDP logons followed by 1 successful 4624 logon from 91.240.118.172.',
  },
  {
    id: 'powershell_escalation',
    label: 'Encoded PowerShell & Admin Add',
    target: 'WIN-WS01 · Windows Security',
    mitre: 'T1059.001 / T1136.001 / T1098',
    summary: 'Emits Event ID 4688 (-EncodedCommand), local account creation (4720), and Administrators escalation (4732).',
  },
  {
    id: 'linux_sudo_cron',
    label: 'Linux Sudo Shell & Cron Job',
    target: 'linux-web01 · auth.log & auditd',
    mitre: 'T1548.003 / T1053.003',
    summary: 'Simulates SSH probe, interactive sudo /bin/sh root shell, and auditd crontab modification.',
  },
  {
    id: 'audit_log_tampering',
    label: 'Audit Log Cleared (Event 1102)',
    target: 'DC01.lab.local · Windows Eventlog',
    mitre: 'T1070.001',
    summary: 'Triggers Windows Event ID 1102 indicating security audit log clearing for defense evasion testing.',
  },
  {
    id: 'baseline_noise',
    label: 'Baseline Normal Operations',
    target: 'WIN-WS01 & linux-web01',
    mitre: 'Benign Telemetry',
    summary: 'Generates normal interactive workstation logon (4624 Type 2) and SSH ED25519 key authentication.',
  },
];

export function LabSimulatorView({
  events,
  onSimulateScenario,
  onInjectCustomRawLog,
  onResetLab,
}: LabSimulatorViewProps) {
  const [sourceFilter, setSourceFilter] = useState<'all' | 'win_security' | 'linux_auth'>('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [selectedEventId, setSelectedEventId] = useState<string>(events[0]?.id ?? '');
  const [customRawLine, setCustomRawLine] = useState(
    '2026-11-27T11:05:14Z DC01.lab.local Microsoft-Windows-Security-Auditing: EventCode=4625 LogonType=10 AccountName=backup_svc SourceNetworkAddress=45.155.205.81 SubStatus=0xC000006A'
  );
  const [lastFeedback, setLastFeedback] = useState<string>('');

  const filteredEvents = useMemo(() => {
    return [...events]
      .sort((a, b) => b.epochMs - a.epochMs)
      .filter((e) => {
        if (sourceFilter !== 'all' && e.index !== sourceFilter) return false;
        if (!searchTerm.trim()) return true;
        const q = searchTerm.toLowerCase();
        return (
          e.rawLine.toLowerCase().includes(q) ||
          e.user.toLowerCase().includes(q) ||
          e.host.toLowerCase().includes(q) ||
          e.eventCode.toLowerCase().includes(q) ||
          e.srcIp.toLowerCase().includes(q)
        );
      });
  }, [events, sourceFilter, searchTerm]);

  const selectedEvent = useMemo(
    () => events.find((e) => e.id === selectedEventId) ?? filteredEvents[0] ?? null,
    [events, selectedEventId, filteredEvents]
  );

  const handleTrigger = (scenario: ScenarioType, label: string) => {
    onSimulateScenario(scenario);
    setLastFeedback(`Injected scenario: ${label}`);
  };

  const handleInjectCustom = (e: React.FormEvent) => {
    e.preventDefault();
    if (!customRawLine.trim()) return;
    onInjectCustomRawLog(customRawLine);
    setLastFeedback('Normalized and indexed custom raw log event.');
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Test Environment &amp; Log Simulator
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Generate controlled Windows Security and Linux authentication events, then inspect raw and parsed telemetry.
          </p>
        </div>

        <button
          type="button"
          onClick={() => {
            onResetLab();
            setLastFeedback('Lab dataset restored to initial baseline.');
          }}
          className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
        >
          <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
          Reset Lab Dataset
        </button>
      </div>

      {/* Controlled Event Generator Grid */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-4 border-b border-slate-100 dark:border-slate-800">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Controlled Security Event Generators
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Simulate adversarial behaviors in the lab to verify Splunk SPL detection rules and alert correlation
            </p>
          </div>
          {lastFeedback && (
            <span className="text-xs font-medium text-sky-700 dark:text-sky-400">
              {lastFeedback}
            </span>
          )}
        </div>

        <div className="mt-4 grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {SCENARIOS.map((sc) => (
            <div
              key={sc.id}
              className="flex flex-col justify-between p-4 border border-slate-200 dark:border-slate-800 rounded-lg bg-slate-50/50 dark:bg-slate-950/40"
            >
              <div>
                <div className="text-xs text-slate-500 dark:text-slate-400">
                  {sc.target} · <span className="font-mono">{sc.mitre}</span>
                </div>
                <h3 className="mt-1.5 text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {sc.label}
                </h3>
                <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                  {sc.summary}
                </p>
              </div>
              <div className="mt-4">
                <button
                  type="button"
                  onClick={() => handleTrigger(sc.id, sc.label)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-slate-900 dark:bg-sky-600 rounded-md hover:bg-slate-800 dark:hover:bg-sky-500 transition-colors whitespace-nowrap"
                >
                  <Play className="w-3 h-3" aria-hidden="true" />
                  Run Scenario
                </button>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Custom Raw Log Injection */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6">
        <div className="pb-3 border-b border-slate-100 dark:border-slate-800">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Ingest Custom Raw Windows / Linux Log Line
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Paste a raw Windows Security Event or Linux /var/log/auth.log line to parse via the Python processor and index immediately
          </p>
        </div>

        <form onSubmit={handleInjectCustom} className="mt-4 flex flex-col sm:flex-row gap-3">
          <label htmlFor="custom-raw-log" className="sr-only">
            Custom raw log line
          </label>
          <input
            id="custom-raw-log"
            type="text"
            value={customRawLine}
            onChange={(e) => setCustomRawLine(e.target.value)}
            className="flex-1 px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-600"
            placeholder="Paste raw Windows EventCode=... or Linux sshd/sudo syslog line"
          />
          <button
            type="submit"
            className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-sky-700 hover:bg-sky-600 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <Plus className="w-3.5 h-3.5" aria-hidden="true" />
            Parse &amp; Ingest Log
          </button>
        </form>
      </section>

      {/* Collected Log Stream & Raw Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <section className="xl:col-span-2 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-slate-100 dark:border-slate-800">
            <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg self-start">
              {(
                [
                  { id: 'all', label: `All (${events.length})` },
                  {
                    id: 'win_security',
                    label: `Windows (${events.filter((e) => e.index === 'win_security').length})`,
                  },
                  {
                    id: 'linux_auth',
                    label: `Linux (${events.filter((e) => e.index === 'linux_auth').length})`,
                  },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setSourceFilter(tab.id)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                    sourceFilter === tab.id
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <div className="relative flex-1 max-w-xs">
              <Search
                className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2"
                aria-hidden="true"
              />
              <input
                type="text"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Filter by IP, user, EventCode..."
                className="w-full pl-8 pr-3 py-1.5 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-600"
              />
            </div>
          </div>

          <div className="mt-3 overflow-x-auto max-h-[460px] overflow-y-auto">
            <table className="w-full text-left border-collapse">
              <thead className="sticky top-0 bg-white dark:bg-slate-900 z-10">
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 pr-3">Timestamp</th>
                  <th className="py-2.5 px-2">Host</th>
                  <th className="py-2.5 px-2">Code</th>
                  <th className="py-2.5 px-2">User</th>
                  <th className="py-2.5 px-2">Source IP</th>
                  <th className="py-2.5 pl-2">Severity</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
                {filteredEvents.map((evt) => {
                  const isSelected = selectedEvent?.id === evt.id;
                  return (
                    <tr
                      key={evt.id}
                      onClick={() => setSelectedEventId(evt.id)}
                      className={`cursor-pointer transition-colors ${
                        isSelected
                          ? 'bg-sky-50/80 dark:bg-sky-950/40'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                      }`}
                    >
                      <td className="py-2.5 pr-3 font-mono tabular-nums text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        {evt.timestamp.slice(11)}
                      </td>
                      <td className="py-2.5 px-2 font-mono text-slate-800 dark:text-slate-200 whitespace-nowrap">
                        {evt.host.replace('.lab.local', '')}
                      </td>
                      <td className="py-2.5 px-2 font-mono font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                        {evt.eventCode}
                      </td>
                      <td className="py-2.5 px-2 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">
                        {evt.user}
                      </td>
                      <td className="py-2.5 px-2 font-mono tabular-nums text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        {evt.srcIp}
                      </td>
                      <td className="py-2.5 pl-2">
                        <SeverityText severity={evt.severity} />
                      </td>
                    </tr>
                  );
                })}
                {filteredEvents.length === 0 && (
                  <tr>
                    <td colSpan={6} className="py-8 text-center text-slate-500 dark:text-slate-400">
                      No events match your current filter.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>

        {/* Event Detail & Raw Line Inspector */}
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6">
          <div className="flex items-center justify-between pb-3 border-b border-slate-100 dark:border-slate-800">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <Terminal className="w-4 h-4 text-slate-500" aria-hidden="true" />
              Event Inspector
            </h2>
            {selectedEvent && (
              <span className="font-mono text-xs text-slate-500 dark:text-slate-400">
                {selectedEvent.id}
              </span>
            )}
          </div>

          {selectedEvent ? (
            <div className="mt-4 space-y-4 text-xs">
              <div className="grid grid-cols-2 gap-y-2.5 gap-x-3">
                <div>
                  <div className="text-slate-500 dark:text-slate-400">Index / Sourcetype</div>
                  <div className="font-mono text-slate-900 dark:text-slate-100 mt-0.5">
                    {selectedEvent.index} · {selectedEvent.sourcetype}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500 dark:text-slate-400">Operating System</div>
                  <div className="text-slate-900 dark:text-slate-100 mt-0.5">
                    {selectedEvent.os}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500 dark:text-slate-400">Action</div>
                  <div className="font-medium text-slate-900 dark:text-slate-100 mt-0.5">
                    {selectedEvent.action}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500 dark:text-slate-400">MITRE Mapping</div>
                  <div className="font-mono text-slate-900 dark:text-slate-100 mt-0.5">
                    {selectedEvent.mitreId
                      ? `${selectedEvent.mitreId} (${selectedEvent.mitreTactic})`
                      : 'Benign / Unmapped'}
                  </div>
                </div>
                {selectedEvent.logonType && (
                  <div className="col-span-2">
                    <div className="text-slate-500 dark:text-slate-400">Logon Type</div>
                    <div className="font-mono text-slate-900 dark:text-slate-100 mt-0.5">
                      {selectedEvent.logonType}
                    </div>
                  </div>
                )}
                {selectedEvent.commandLine && (
                  <div className="col-span-2">
                    <div className="text-slate-500 dark:text-slate-400">Command Line</div>
                    <div className="font-mono text-[11px] bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded p-2 mt-1 break-all text-slate-800 dark:text-slate-200">
                      {selectedEvent.commandLine}
                    </div>
                  </div>
                )}
              </div>

              <div className="pt-3 border-t border-slate-100 dark:border-slate-800">
                <div className="text-slate-500 dark:text-slate-400 mb-1.5">Raw Telemetry Line</div>
                <pre className="font-mono text-[11px] leading-relaxed bg-slate-950 text-slate-100 p-3 rounded-lg overflow-x-auto whitespace-pre-wrap break-all">
                  {selectedEvent.rawLine}
                </pre>
              </div>
            </div>
          ) : (
            <div className="py-10 text-center text-xs text-slate-500">
              Select a log event to inspect its raw payload and parsed attributes.
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
