import { ArrowUpRight, Filter, Printer, Search } from 'lucide-react';
import { useMemo, useState } from 'react';
import { MitreTechnique, RawLogEvent, SecurityAlert } from '../types/siem';
import { AlertStatusText, SeverityText } from './SeverityText';

interface OverviewDashboardProps {
  events: RawLogEvent[];
  alerts: SecurityAlert[];
  techniques: MitreTechnique[];
  onInspectAlert: (alertId: string) => void;
  onRunSplQuery: (spl: string) => void;
}

export function OverviewDashboard({
  events,
  alerts,
  techniques,
  onInspectAlert,
  onRunSplQuery,
}: OverviewDashboardProps) {
  const [hostFilter, setHostFilter] = useState<string>('all');

  const hosts = useMemo(
    () => Array.from(new Set(events.map((e) => e.host))).sort(),
    [events]
  );

  const filteredEvents = useMemo(
    () => (hostFilter === 'all' ? events : events.filter((e) => e.host === hostFilter)),
    [events, hostFilter]
  );

  const stats = useMemo(() => {
    const winCount = filteredEvents.filter((e) => e.index === 'win_security').length;
    const linuxCount = filteredEvents.filter((e) => e.index === 'linux_auth').length;
    const failedAuth = filteredEvents.filter(
      (e) => e.eventCode === '4625' || e.eventCode === 'SSHD_FAIL'
    ).length;
    const openAlerts = alerts.filter(
      (a) => a.status === 'Open' || a.status === 'Investigating' || a.status === 'Escalated'
    ).length;
    const observedMitre = new Set(
      filteredEvents.map((e) => e.mitreId).filter(Boolean)
    ).size;

    return {
      total: filteredEvents.length,
      winCount,
      linuxCount,
      failedAuth,
      openAlerts,
      observedMitre,
      totalMitre: techniques.length,
    };
  }, [filteredEvents, alerts, techniques]);

  // Group events into hourly/chronological buckets for stacked bar chart
  const timelineBuckets = useMemo(() => {
    const map = new Map<
      string,
      { label: string; windows: number; linux: number; critical: number }
    >();
    const sorted = [...filteredEvents].sort((a, b) => a.epochMs - b.epochMs);
    for (const evt of sorted) {
      const hourMin = evt.timestamp.slice(11, 16); // HH:mm
      const bucketKey = `${hourMin.slice(0, 4)}0`; // 10-minute intervals
      const current = map.get(bucketKey) ?? {
        label: bucketKey,
        windows: 0,
        linux: 0,
        critical: 0,
      };
      if (evt.index === 'win_security') current.windows += 1;
      else current.linux += 1;
      if (evt.severity === 'Critical' || evt.severity === 'High') current.critical += 1;
      map.set(bucketKey, current);
    }
    return Array.from(map.values());
  }, [filteredEvents]);

  const maxBucketTotal = useMemo(
    () => Math.max(1, ...timelineBuckets.map((b) => b.windows + b.linux)),
    [timelineBuckets]
  );

  // Top Source IPs
  const topSourceIps = useMemo(() => {
    const counts = new Map<
      string,
      { ip: string; total: number; failures: number; hosts: Set<string> }
    >();
    for (const evt of filteredEvents) {
      const entry = counts.get(evt.srcIp) ?? {
        ip: evt.srcIp,
        total: 0,
        failures: 0,
        hosts: new Set<string>(),
      };
      entry.total += 1;
      if (evt.status === 'Failure') entry.failures += 1;
      entry.hosts.add(evt.host);
      counts.set(evt.srcIp, entry);
    }
    return Array.from(counts.values())
      .sort((a, b) => b.total - a.total)
      .slice(0, 5);
  }, [filteredEvents]);

  // Event Code breakdown
  const eventCodeBreakdown = useMemo(() => {
    const map = new Map<string, { code: string; action: string; count: number }>();
    for (const evt of filteredEvents) {
      const item = map.get(evt.eventCode) ?? {
        code: evt.eventCode,
        action: evt.action,
        count: 0,
      };
      item.count += 1;
      map.set(evt.eventCode, item);
    }
    return Array.from(map.values())
      .sort((a, b) => b.count - a.count)
      .slice(0, 6);
  }, [filteredEvents]);

  return (
    <div className="space-y-6">
      {/* Page Title & Toolbar */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Security Monitoring Dashboard
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Real-time Splunk index telemetry across Windows Security Event Logs, Linux auth.log, and auditd.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 no-print">
          <div className="flex items-center gap-2 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg px-3 py-1.5">
            <Filter className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
            <label htmlFor="host-filter" className="sr-only">
              Filter by host
            </label>
            <select
              id="host-filter"
              value={hostFilter}
              onChange={(e) => setHostFilter(e.target.value)}
              className="text-xs font-medium bg-transparent text-slate-700 dark:text-slate-200 focus:outline-none"
            >
              <option value="all">All Lab Hosts ({hosts.length})</option>
              {hosts.map((h) => (
                <option key={h} value={h}>
                  {h}
                </option>
              ))}
            </select>
          </div>

          <button
            type="button"
            onClick={() => window.print()}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
          >
            <Printer className="w-3.5 h-3.5" aria-hidden="true" />
            Print Dashboard View
          </button>
        </div>
      </div>

      {/* 4-Column KPI Summary Strip (Single Elevation, Hairline Dividers) */}
      <div className="grid grid-cols-2 lg:grid-cols-4 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Indexed Events
          </div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
              {stats.total}
            </span>
            <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              {stats.winCount} Win · {stats.linuxCount} Linux
            </span>
          </div>
        </div>

        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Failed Auth Events
          </div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="text-2xl font-semibold font-mono tabular-nums text-amber-700 dark:text-amber-400">
              {stats.failedAuth}
            </span>
            <span className="text-xs text-slate-500 dark:text-slate-400">
              4625 &amp; SSHD_FAIL
            </span>
          </div>
        </div>

        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Active Security Alerts
          </div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="text-2xl font-semibold font-mono tabular-nums text-red-700 dark:text-red-400">
              {stats.openAlerts}
            </span>
            <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              {alerts.length} Total Alerts
            </span>
          </div>
        </div>

        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            MITRE ATT&amp;CK Observed
          </div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="text-2xl font-semibold font-mono tabular-nums text-sky-700 dark:text-sky-400">
              {stats.observedMitre}/{stats.totalMitre}
            </span>
            <span className="text-xs text-slate-500 dark:text-slate-400">
              Techniques Mapped
            </span>
          </div>
        </div>
      </div>

      {/* Main Focal Visualization: Event Volume Timeline */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-slate-100 dark:border-slate-800">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Log Ingestion &amp; Threat Activity Timeline
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              10-minute aggregation buckets grouped by Splunk index (win_security vs. linux_auth)
            </p>
          </div>
          <div className="flex items-center gap-5 text-xs text-slate-600 dark:text-slate-300">
            <span className="inline-flex items-center gap-2">
              <span className="w-2.5 h-2.5 rounded-xs bg-sky-600 dark:bg-sky-500" aria-hidden="true" />
              win_security
            </span>
            <span className="inline-flex items-center gap-2">
              <span className="w-2.5 h-2.5 rounded-xs bg-teal-600 dark:bg-teal-500" aria-hidden="true" />
              linux_auth
            </span>
          </div>
        </div>

        {timelineBuckets.length === 0 ? (
          <div className="py-12 text-center text-sm text-slate-500 dark:text-slate-400">
            No log events match the selected host filter.
          </div>
        ) : (
          <div className="mt-6">
            <div className="h-44 flex items-end gap-3 px-2">
              {timelineBuckets.map((bucket) => {
                const total = bucket.windows + bucket.linux;
                const winHeightPct = (bucket.windows / maxBucketTotal) * 100;
                const linuxHeightPct = (bucket.linux / maxBucketTotal) * 100;
                return (
                  <div
                    key={bucket.label}
                    className="flex-1 flex flex-col items-center h-full justify-end group"
                  >
                    <div className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400 mb-1.5">
                      {total}
                    </div>
                    <div className="w-full max-w-[44px] flex flex-col justify-end h-32 bg-slate-100 dark:bg-slate-800/60 rounded-t-sm overflow-hidden">
                      {bucket.linux > 0 && (
                        <div
                          style={{ height: `${Math.max(8, linuxHeightPct)}%` }}
                          className="w-full bg-teal-600 dark:bg-teal-500 transition-opacity group-hover:opacity-90"
                          title={`linux_auth: ${bucket.linux}`}
                        />
                      )}
                      {bucket.windows > 0 && (
                        <div
                          style={{ height: `${Math.max(8, winHeightPct)}%` }}
                          className="w-full bg-sky-600 dark:bg-sky-500 transition-opacity group-hover:opacity-90"
                          title={`win_security: ${bucket.windows}`}
                        />
                      )}
                    </div>
                    <div className="mt-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
                      {bucket.label}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </section>

      {/* Analytical Breakdown Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Top Source IPs */}
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6">
          <div className="flex items-center justify-between pb-3 border-b border-slate-100 dark:border-slate-800">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Top Source IP Addresses
            </h2>
            <span className="text-xs text-slate-500 dark:text-slate-400">
              Click IP to pivot in Splunk
            </span>
          </div>

          <div className="mt-3 overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 pr-4">Source IP</th>
                  <th className="py-2.5 px-3">Targets</th>
                  <th className="py-2.5 px-3 text-right">Failures</th>
                  <th className="py-2.5 pl-3 text-right">Events</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800 text-sm">
                {topSourceIps.map((item) => (
                  <tr
                    key={item.ip}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors"
                  >
                    <td className="py-2.5 pr-4 font-mono text-xs text-slate-900 dark:text-slate-100">
                      <button
                        type="button"
                        onClick={() =>
                          onRunSplQuery(`* src_ip=${item.ip} | table timestamp, host, eventCode, user, action, severity`)
                        }
                        className="inline-flex items-center gap-1.5 text-sky-700 dark:text-sky-400 hover:underline focus-visible:outline-2 focus-visible:outline-sky-600"
                      >
                        {item.ip}
                        <Search className="w-3 h-3" aria-hidden="true" />
                      </button>
                    </td>
                    <td className="py-2.5 px-3 text-xs text-slate-600 dark:text-slate-300 font-mono">
                      {Array.from(item.hosts).join(', ')}
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono text-xs tabular-nums text-amber-700 dark:text-amber-400">
                      {item.failures}
                    </td>
                    <td className="py-2.5 pl-3 text-right font-mono text-xs font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                      {item.total}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Top Event IDs / Signatures */}
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6">
          <div className="flex items-center justify-between pb-3 border-b border-slate-100 dark:border-slate-800">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Top Security Event Signatures
            </h2>
            <span className="text-xs text-slate-500 dark:text-slate-400">
              Windows Event IDs &amp; Linux Actions
            </span>
          </div>

          <div className="mt-4 space-y-3">
            {eventCodeBreakdown.map((item) => {
              const pct = Math.round((item.count / Math.max(1, filteredEvents.length)) * 100);
              return (
                <div key={item.code} className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <div className="flex items-center gap-2 min-w-0">
                      <button
                        type="button"
                        onClick={() =>
                          onRunSplQuery(
                            `* EventCode=${item.code} | table timestamp, host, user, src_ip, action, severity`
                          )
                        }
                        className="font-mono font-semibold text-sky-700 dark:text-sky-400 hover:underline shrink-0"
                      >
                        {item.code}
                      </button>
                      <span className="text-slate-400" aria-hidden="true">·</span>
                      <span className="text-slate-700 dark:text-slate-300 truncate">
                        {item.action}
                      </span>
                    </div>
                    <span className="font-mono tabular-nums text-slate-600 dark:text-slate-400 shrink-0 ml-3">
                      {item.count} ({pct}%)
                    </span>
                  </div>
                  <div className="h-1.5 w-full bg-slate-100 dark:bg-slate-800 rounded-sm overflow-hidden">
                    <div
                      className="h-full bg-slate-700 dark:bg-slate-300"
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      </div>

      {/* Triggered Security Alerts Table */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6">
        <div className="flex items-center justify-between pb-3 border-b border-slate-100 dark:border-slate-800">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Triggered Detection Alerts
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Correlated Splunk rule hits awaiting triage or documented in investigation reports
            </p>
          </div>
          <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {alerts.length} alerts
          </span>
        </div>

        <div className="mt-3 overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                <th className="py-2.5 pr-4">Alert ID</th>
                <th className="py-2.5 px-3">Detection Title</th>
                <th className="py-2.5 px-3">Host / Account</th>
                <th className="py-2.5 px-3">MITRE ATT&amp;CK</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 pl-3 text-right no-print">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800 text-sm">
              {alerts.map((alert) => (
                <tr
                  key={alert.id}
                  className="hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors"
                >
                  <td className="py-3 pr-4 font-mono text-xs font-medium text-slate-700 dark:text-slate-300 whitespace-nowrap">
                    {alert.id}
                  </td>
                  <td className="py-3 px-3 text-xs font-medium text-slate-900 dark:text-slate-100 max-w-xs">
                    <div className="truncate">{alert.title}</div>
                    <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 mt-0.5 tabular-nums">
                      {alert.triggeredAt} · Src: {alert.srcIp}
                    </div>
                  </td>
                  <td className="py-3 px-3 text-xs font-mono text-slate-600 dark:text-slate-300 whitespace-nowrap">
                    {alert.host} · {alert.targetUser}
                  </td>
                  <td className="py-3 px-3 text-xs text-slate-600 dark:text-slate-300 whitespace-nowrap">
                    <span className="font-mono font-medium">{alert.mitreId}</span>
                    <span className="text-slate-400 mx-1.5" aria-hidden="true">·</span>
                    <span>{alert.mitreTactic}</span>
                  </td>
                  <td className="py-3 px-3">
                    <SeverityText severity={alert.severity} />
                  </td>
                  <td className="py-3 px-3">
                    <AlertStatusText status={alert.status} />
                  </td>
                  <td className="py-3 pl-3 text-right no-print">
                    <button
                      type="button"
                      onClick={() => onInspectAlert(alert.id)}
                      className="inline-flex items-center gap-1 text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap"
                    >
                      Investigate
                      <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
