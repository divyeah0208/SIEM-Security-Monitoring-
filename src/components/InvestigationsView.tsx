import { Check, Download, FileText } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { AlertStatus, RawLogEvent, SecurityAlert } from '../types/siem';
import { buildIncidentMarkdown, downloadTextFile } from '../utils/reportExporter';
import { AlertStatusText, SeverityText } from './SeverityText';

interface InvestigationsViewProps {
  alerts: SecurityAlert[];
  events: RawLogEvent[];
  selectedAlertId: string;
  onSelectAlert: (id: string) => void;
  onUpdateAlert: (updated: SecurityAlert) => void;
}

const STATUS_OPTIONS: AlertStatus[] = [
  'Open',
  'Investigating',
  'Escalated',
  'Resolved',
  'False Positive',
];

export function InvestigationsView({
  alerts,
  events,
  selectedAlertId,
  onSelectAlert,
  onUpdateAlert,
}: InvestigationsViewProps) {
  const activeAlert = useMemo(
    () => alerts.find((a) => a.id === selectedAlertId) ?? alerts[0] ?? null,
    [alerts, selectedAlertId]
  );

  const [notes, setNotes] = useState(activeAlert?.analystNotes ?? '');
  const [rootCause, setRootCause] = useState(activeAlert?.rootCause ?? '');
  const [containment, setContainment] = useState(activeAlert?.containmentSteps ?? '');
  const [savedFlag, setSavedFlag] = useState(false);

  useEffect(() => {
    if (activeAlert) {
      setNotes(activeAlert.analystNotes);
      setRootCause(activeAlert.rootCause);
      setContainment(activeAlert.containmentSteps);
    }
  }, [activeAlert?.id]);

  const evidenceEvents = useMemo(() => {
    if (!activeAlert) return [];
    return events
      .filter((e) => activeAlert.evidenceEventIds.includes(e.id))
      .sort((a, b) => a.epochMs - b.epochMs);
  }, [activeAlert, events]);

  const handleSaveFindings = (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeAlert) return;
    onUpdateAlert({
      ...activeAlert,
      analystNotes: notes,
      rootCause,
      containmentSteps: containment,
    });
    setSavedFlag(true);
    setTimeout(() => setSavedFlag(false), 1800);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Alert Triage &amp; Investigation Reports
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Investigate correlated SIEM alerts, review underlying raw logs, document root cause, and export incident reports.
          </p>
        </div>

        {activeAlert && (
          <button
            type="button"
            onClick={() =>
              downloadTextFile(
                `${activeAlert.id}_investigation_report.md`,
                buildIncidentMarkdown(activeAlert, events)
              )
            }
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-slate-900 dark:bg-sky-600 rounded-lg hover:bg-slate-800 dark:hover:bg-sky-500 transition-colors whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            Export Incident Report (.md)
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Alert Queue List */}
        <section className="lg:col-span-4 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg divide-y divide-slate-100 dark:divide-slate-800 self-start">
          <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Incident Queue ({alerts.length})
            </h2>
          </div>

          {alerts.map((alert) => {
            const isSelected = activeAlert?.id === alert.id;
            return (
              <button
                key={alert.id}
                type="button"
                onClick={() => onSelectAlert(alert.id)}
                className={`w-full text-left p-4 transition-colors ${
                  isSelected
                    ? 'bg-sky-50/70 dark:bg-sky-950/40'
                    : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                }`}
              >
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-mono font-medium text-slate-600 dark:text-slate-400">
                    {alert.id}
                  </span>
                  <SeverityText severity={alert.severity} />
                </div>
                <div className="mt-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100 leading-snug">
                  {alert.title}
                </div>
                <div className="mt-2 flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                  <span className="font-mono">
                    {alert.host.replace('.lab.local', '')} · {alert.mitreId}
                  </span>
                  <AlertStatusText status={alert.status} />
                </div>
              </button>
            );
          })}
        </section>

        {/* Active Investigation Detail */}
        {activeAlert && (
          <section className="lg:col-span-8 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-6">
            <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4 pb-4 border-b border-slate-100 dark:border-slate-800">
              <div>
                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                  <span className="font-mono font-semibold text-slate-700 dark:text-slate-300">
                    {activeAlert.id}
                  </span>
                  <span aria-hidden="true">·</span>
                  <SeverityText severity={activeAlert.severity} />
                  <span aria-hidden="true">·</span>
                  <span className="font-mono">{activeAlert.mitreId}</span>
                  <span>({activeAlert.mitreTactic})</span>
                </div>
                <h2 className="mt-1.5 text-lg font-semibold text-slate-900 dark:text-slate-100">
                  {activeAlert.title}
                </h2>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                  {activeAlert.summary}
                </p>
              </div>
            </div>

            {/* Status Switcher */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg">
                {STATUS_OPTIONS.map((status) => (
                  <button
                    key={status}
                    type="button"
                    onClick={() =>
                      onUpdateAlert({
                        ...activeAlert,
                        status,
                      })
                    }
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                      activeAlert.status === status
                        ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    {status}
                  </button>
                ))}
              </div>

              <div className="text-xs font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                Host: {activeAlert.host} · Src: {activeAlert.srcIp}
              </div>
            </div>

            {/* Correlated Forensic Timeline */}
            <div>
              <h3 className="text-xs font-semibold text-slate-800 dark:text-slate-200 mb-2 flex items-center gap-1.5">
                <FileText className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
                Correlated Telemetry Timeline ({evidenceEvents.length} Events)
              </h3>
              <div className="border border-slate-200 dark:border-slate-800 rounded-lg overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead className="bg-slate-50 dark:bg-slate-950 border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                    <tr>
                      <th className="py-2 px-3">Timestamp</th>
                      <th className="py-2 px-3">Code</th>
                      <th className="py-2 px-3">User</th>
                      <th className="py-2 px-3">Action / Raw Detail</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {evidenceEvents.map((evt) => (
                      <tr key={evt.id}>
                        <td className="py-2 px-3 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                          {evt.timestamp.slice(11)}
                        </td>
                        <td className="py-2 px-3 font-mono font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                          {evt.eventCode}
                        </td>
                        <td className="py-2 px-3 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">
                          {evt.user}
                        </td>
                        <td className="py-2 px-3 text-slate-700 dark:text-slate-300">
                          <div className="font-medium">{evt.action}</div>
                          <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 break-all mt-0.5">
                            {evt.rawLine}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Analyst Documentation Form */}
            <form onSubmit={handleSaveFindings} className="space-y-4 pt-2 border-t border-slate-100 dark:border-slate-800">
              <div>
                <label
                  htmlFor="analyst-notes"
                  className="block text-xs font-semibold text-slate-800 dark:text-slate-200 mb-1.5"
                >
                  Analyst Triage Notes
                </label>
                <textarea
                  id="analyst-notes"
                  rows={2}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  className="w-full p-2.5 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-600"
                />
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label
                    htmlFor="root-cause"
                    className="block text-xs font-semibold text-slate-800 dark:text-slate-200 mb-1.5"
                  >
                    Root Cause Analysis
                  </label>
                  <textarea
                    id="root-cause"
                    rows={3}
                    value={rootCause}
                    onChange={(e) => setRootCause(e.target.value)}
                    className="w-full p-2.5 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-600"
                  />
                </div>

                <div>
                  <label
                    htmlFor="containment-steps"
                    className="block text-xs font-semibold text-slate-800 dark:text-slate-200 mb-1.5"
                  >
                    Containment &amp; Remediation Actions
                  </label>
                  <textarea
                    id="containment-steps"
                    rows={3}
                    value={containment}
                    onChange={(e) => setContainment(e.target.value)}
                    className="w-full p-2.5 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-600"
                  />
                </div>
              </div>

              <div className="flex items-center justify-between pt-1">
                <span className="text-xs text-emerald-700 dark:text-emerald-400 font-medium">
                  {savedFlag ? 'Investigation findings saved to session.' : ''}
                </span>
                <button
                  type="submit"
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-sky-700 hover:bg-sky-600 rounded-lg transition-colors whitespace-nowrap"
                >
                  {savedFlag && <Check className="w-3.5 h-3.5" aria-hidden="true" />}
                  Save Investigation Report
                </button>
              </div>
            </form>
          </section>
        )}
      </div>
    </div>
  );
}
