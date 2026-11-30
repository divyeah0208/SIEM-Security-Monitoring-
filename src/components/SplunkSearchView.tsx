import { Check, Copy, Download, Play, Search } from 'lucide-react';
import { useMemo, useState } from 'react';
import { DetectionRule, RawLogEvent } from '../types/siem';
import { buildSavedSearchesConf, downloadTextFile } from '../utils/reportExporter';
import { executeSplQuery } from '../utils/splEngine';
import { SeverityText } from './SeverityText';

interface SplunkSearchViewProps {
  events: RawLogEvent[];
  rules: DetectionRule[];
  initialQuery: string;
}

const QUICK_SPL_SNIPPETS = [
  {
    label: 'All Failed Logons by IP',
    spl: '(EventCode=4625 OR EventCode=SSHD_FAIL) | stats count by src_ip, user | sort -count',
  },
  {
    label: 'Windows Event Summary',
    spl: 'index=win_security | stats count by eventCode, action | sort -count',
  },
  {
    label: 'Linux Sudo & Cron Audit',
    spl: 'index=linux_auth (EventCode=SUDO_EXEC OR EventCode=CRON_PERSIST) | table timestamp, host, user, commandLine, mitre_id',
  },
  {
    label: 'Critical Severity Timeline',
    spl: 'severity=Critical | table timestamp, host, eventCode, user, src_ip, action, mitre_id | sort -timestamp',
  },
];

export function SplunkSearchView({
  events,
  rules,
  initialQuery,
}: SplunkSearchViewProps) {
  const [query, setQuery] = useState(
    initialQuery || rules[0].splQuery
  );
  const [submittedQuery, setSubmittedQuery] = useState(
    initialQuery || rules[0].splQuery
  );
  const [copiedRuleId, setCopiedRuleId] = useState<string | null>(null);

  const result = useMemo(
    () => executeSplQuery(submittedQuery, events),
    [submittedQuery, events]
  );

  const handleRun = (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    setSubmittedQuery(query);
  };

  const handleLoadRule = (spl: string) => {
    setQuery(spl);
    setSubmittedQuery(spl);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleCopySpl = async (ruleId: string, spl: string) => {
    await navigator.clipboard.writeText(spl);
    setCopiedRuleId(ruleId);
    setTimeout(() => setCopiedRuleId(null), 1600);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Splunk SPL Search &amp; Detection Rules
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Execute Search Processing Language (SPL) queries against live lab indexes and manage scheduled detection rules.
          </p>
        </div>

        <button
          type="button"
          onClick={() =>
            downloadTextFile(
              'savedsearches.conf',
              buildSavedSearchesConf(rules),
              'text/plain'
            )
          }
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-slate-900 dark:bg-sky-600 rounded-lg hover:bg-slate-800 dark:hover:bg-sky-500 transition-colors whitespace-nowrap shrink-0"
        >
          <Download className="w-3.5 h-3.5" aria-hidden="true" />
          Export savedsearches.conf
        </button>
      </div>

      {/* Interactive SPL Console */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6">
        <form onSubmit={handleRun} className="space-y-3">
          <div className="flex items-center justify-between">
            <label
              htmlFor="spl-search-input"
              className="text-xs font-semibold text-slate-700 dark:text-slate-300"
            >
              SPL Search Bar (Supports index=, sourcetype=, EventCode=, IN(), OR, stats count by, where, sort, table, head)
            </label>
            <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
              {events.length} events indexed
            </span>
          </div>

          <div className="flex flex-col sm:flex-row gap-3">
            <div className="relative flex-1">
              <Search
                className="w-4 h-4 text-slate-400 absolute left-3 top-3"
                aria-hidden="true"
              />
              <textarea
                id="spl-search-input"
                rows={2}
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && !e.shiftKey) {
                    e.preventDefault();
                    handleRun();
                  }
                }}
                className="w-full pl-9 pr-3 py-2.5 text-xs font-mono bg-slate-950 text-sky-200 border border-slate-800 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-600"
                placeholder="index=win_security EventCode IN (4625, 4624) | stats count by src_ip, user | where count >= 5"
              />
            </div>

            <button
              type="submit"
              className="inline-flex items-center justify-center gap-2 px-5 py-2.5 text-xs font-medium text-white bg-sky-700 hover:bg-sky-600 rounded-lg transition-colors whitespace-nowrap shrink-0 self-start sm:self-stretch"
            >
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
              Run SPL Search
            </button>
          </div>

          {/* Quick SPL Presets */}
          <div className="flex flex-wrap items-center gap-2 pt-1">
            <span className="text-xs text-slate-500 dark:text-slate-400">Quick Queries:</span>
            {QUICK_SPL_SNIPPETS.map((s) => (
              <button
                key={s.label}
                type="button"
                onClick={() => handleLoadRule(s.spl)}
                className="px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-300 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-md transition-colors whitespace-nowrap"
              >
                {s.label}
              </button>
            ))}
          </div>
        </form>

        {/* Results Output */}
        <div className="mt-5 pt-4 border-t border-slate-100 dark:border-slate-800">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3 text-xs">
            <div className="text-slate-600 dark:text-slate-400 font-mono tabular-nums">
              {result.error ? (
                <span className="text-red-600 dark:text-red-400">{result.error}</span>
              ) : (
                <>
                  Matched <strong className="text-slate-900 dark:text-slate-100">{result.totalMatchedEvents}</strong> raw events · Showing{' '}
                  <strong className="text-slate-900 dark:text-slate-100">{result.rows.length}</strong>{' '}
                  {result.isAggregated ? 'aggregated rows' : 'records'} ({result.executionTimeMs} ms)
                </>
              )}
            </div>
          </div>

          {!result.error && result.rows.length > 0 && (
            <div className="overflow-x-auto max-h-80 overflow-y-auto border border-slate-200 dark:border-slate-800 rounded-lg">
              <table className="w-full text-left border-collapse">
                <thead className="sticky top-0 bg-slate-50 dark:bg-slate-950 border-b border-slate-200 dark:border-slate-800">
                  <tr className="text-xs font-medium text-slate-600 dark:text-slate-400">
                    {result.columns.map((col) => (
                      <th key={col} className="py-2.5 px-3 font-mono whitespace-nowrap">
                        {col}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
                  {result.rows.map((row, idx) => (
                    <tr
                      key={idx}
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
                    >
                      {result.columns.map((col) => (
                        <td
                          key={col}
                          className="py-2 px-3 font-mono tabular-nums text-slate-800 dark:text-slate-200 max-w-md truncate"
                          title={String(row[col] ?? '')}
                        >
                          {String(row[col] ?? '—')}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {!result.error && result.rows.length === 0 && (
            <div className="py-8 text-center text-xs text-slate-500 dark:text-slate-400 border border-dashed border-slate-200 dark:border-slate-800 rounded-lg">
              Query returned 0 matching records. Try broadening the index or triggering a scenario in the Lab Simulator.
            </div>
          )}
        </div>
      </section>

      {/* Detection Rule Catalog */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6">
        <div className="pb-4 border-b border-slate-100 dark:border-slate-800">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Splunk Scheduled Detection Rules ({rules.length})
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Correlated SPL signatures with MITRE ATT&amp;CK mappings, trigger thresholds, and false-positive tuning notes
          </p>
        </div>

        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {rules.map((rule) => (
            <div key={rule.id} className="py-5 first:pt-4 last:pb-1 space-y-3">
              <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-3">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                    <SeverityText severity={rule.severity} />
                    <span aria-hidden="true">·</span>
                    <span className="font-mono font-medium text-slate-700 dark:text-slate-300">
                      {rule.mitreId}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>{rule.mitreTactic}</span>
                    <span aria-hidden="true">·</span>
                    <span>{rule.schedule}</span>
                  </div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    {rule.name}
                  </h3>
                  <p className="text-xs text-slate-600 dark:text-slate-400 max-w-3xl leading-relaxed">
                    {rule.description}
                  </p>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => handleCopySpl(rule.id, rule.splQuery)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-md transition-colors whitespace-nowrap"
                  >
                    {copiedRuleId === rule.id ? (
                      <Check className="w-3.5 h-3.5 text-emerald-600" aria-hidden="true" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                    )}
                    {copiedRuleId === rule.id ? 'Copied' : 'Copy SPL'}
                  </button>

                  <button
                    type="button"
                    onClick={() => handleLoadRule(rule.splQuery)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-slate-900 dark:bg-sky-600 hover:bg-slate-800 dark:hover:bg-sky-500 rounded-md transition-colors whitespace-nowrap"
                  >
                    <Play className="w-3 h-3" aria-hidden="true" />
                    Run in Console
                  </button>
                </div>
              </div>

              <pre className="p-3 text-xs font-mono bg-slate-950 text-sky-200 rounded-lg overflow-x-auto">
                {rule.splQuery}
              </pre>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs text-slate-600 dark:text-slate-400">
                <div>
                  <span className="font-semibold text-slate-800 dark:text-slate-200">
                    Alert Threshold:
                  </span>{' '}
                  {rule.thresholdCondition}
                </div>
                <div>
                  <span className="font-semibold text-slate-800 dark:text-slate-200">
                    False Positive Tuning:
                  </span>{' '}
                  {rule.falsePositiveNotes}
                </div>
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
