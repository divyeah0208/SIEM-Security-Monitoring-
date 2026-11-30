import { ArrowUpRight, ShieldCheck } from 'lucide-react';
import { useMemo, useState } from 'react';
import { DetectionRule, MitreTechnique, RawLogEvent } from '../types/siem';

interface MitreMatrixViewProps {
  techniques: MitreTechnique[];
  events: RawLogEvent[];
  rules: DetectionRule[];
  onRunSplQuery: (spl: string) => void;
}

const TACTIC_ORDER = [
  'Initial Access',
  'Execution',
  'Persistence',
  'Privilege Escalation',
  'Defense Evasion',
  'Credential Access',
  'Discovery',
  'Lateral Movement',
];

export function MitreMatrixView({
  techniques,
  events,
  rules,
  onRunSplQuery,
}: MitreMatrixViewProps) {
  const [selectedId, setSelectedId] = useState<string>(techniques[0]?.id ?? 'T1110.001');

  const hitCounts = useMemo(() => {
    const map = new Map<string, number>();
    for (const evt of events) {
      if (evt.mitreId) {
        map.set(evt.mitreId, (map.get(evt.mitreId) ?? 0) + 1);
      }
    }
    return map;
  }, [events]);

  const selectedTechnique = useMemo(
    () => techniques.find((t) => t.id === selectedId) ?? techniques[0],
    [techniques, selectedId]
  );

  const matchingEvents = useMemo(
    () => events.filter((e) => e.mitreId === selectedTechnique?.id),
    [events, selectedTechnique]
  );

  const linkedRules = useMemo(
    () =>
      rules.filter((r) => selectedTechnique?.detectionRuleIds.includes(r.id)),
    [rules, selectedTechnique]
  );

  const coveredCount = techniques.filter(
    (t) => t.observedInLab || (hitCounts.get(t.id) ?? 0) > 0
  ).length;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            MITRE ATT&amp;CK Behavioral Mapping
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Adversarial techniques observed across Windows and Linux lab logs mapped to Splunk detection coverage.
          </p>
        </div>

        <div className="text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
          Coverage: <strong className="text-slate-900 dark:text-slate-100">{coveredCount}/{techniques.length}</strong> lab techniques instrumented
        </div>
      </div>

      {/* Tactic Column Matrix */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 overflow-x-auto">
        <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-8 gap-3 min-w-[760px]">
          {TACTIC_ORDER.map((tactic) => {
            const items = techniques.filter((t) => t.tactic === tactic);
            return (
              <div key={tactic} className="space-y-2">
                <div className="pb-2 border-b border-slate-200 dark:border-slate-800">
                  <h2 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    {tactic}
                  </h2>
                  <div className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400 mt-0.5">
                    {items.length} technique{items.length === 1 ? '' : 's'}
                  </div>
                </div>

                <div className="space-y-2">
                  {items.map((tech) => {
                    const hits = hitCounts.get(tech.id) ?? 0;
                    const isSelected = selectedTechnique?.id === tech.id;
                    const isObserved = tech.observedInLab || hits > 0;
                    return (
                      <button
                        key={tech.id}
                        type="button"
                        onClick={() => setSelectedId(tech.id)}
                        className={`w-full text-left p-2.5 rounded-lg border transition-colors ${
                          isSelected
                            ? 'border-sky-600 bg-sky-50/70 dark:bg-sky-950/50 dark:border-sky-500'
                            : isObserved
                            ? 'border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/40 hover:border-slate-300 dark:hover:border-slate-700'
                            : 'border-dashed border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 opacity-75 hover:opacity-100'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-1">
                          <span className="font-mono text-[11px] font-semibold text-sky-700 dark:text-sky-400">
                            {tech.id}
                          </span>
                          <span className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
                            {hits > 0 ? `${hits} hits` : 'Planned'}
                          </span>
                        </div>
                        <div className="mt-1 text-xs font-medium text-slate-900 dark:text-slate-100 leading-snug">
                          {tech.name}
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* Technique Inspector */}
      {selectedTechnique && (
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-100 dark:border-slate-800">
            <div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                <span className="font-mono font-semibold text-sky-700 dark:text-sky-400">
                  {selectedTechnique.id}
                </span>{' '}
                · {selectedTechnique.tactic} ·{' '}
                {selectedTechnique.observedInLab ? 'Observed in Lab' : 'Coverage Gap / Planned'}
              </div>
              <h2 className="mt-1 text-lg font-semibold text-slate-900 dark:text-slate-100">
                {selectedTechnique.name}
              </h2>
            </div>

            <button
              type="button"
              onClick={() =>
                onRunSplQuery(
                  `* mitre_id=${selectedTechnique.id} | table timestamp, host, eventCode, user, src_ip, action, severity`
                )
              }
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-slate-900 dark:bg-sky-600 hover:bg-slate-800 dark:hover:bg-sky-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              Search Technique in Splunk
              <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>

          <div className="mt-4 grid grid-cols-1 lg:grid-cols-3 gap-6 text-xs">
            <div className="lg:col-span-2 space-y-4">
              <div>
                <h3 className="font-semibold text-slate-800 dark:text-slate-200 mb-1">
                  Technique Behavior &amp; Lab Observation
                </h3>
                <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
                  {selectedTechnique.description}
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2">
                <div>
                  <h3 className="font-semibold text-slate-800 dark:text-slate-200 mb-1.5">
                    Telemetry Sources
                  </h3>
                  <ul className="space-y-1 text-slate-600 dark:text-slate-400 font-mono">
                    {selectedTechnique.logSources.map((src) => (
                      <li key={src}>{src}</li>
                    ))}
                  </ul>
                </div>

                <div>
                  <h3 className="font-semibold text-slate-800 dark:text-slate-200 mb-1.5">
                    Observed Signatures
                  </h3>
                  <ul className="space-y-1 text-slate-600 dark:text-slate-400 font-mono">
                    {selectedTechnique.eventSignatures.map((sig) => (
                      <li key={sig} className="truncate" title={sig}>
                        {sig}
                      </li>
                    ))}
                  </ul>
                </div>
              </div>

              {matchingEvents.length > 0 && (
                <div className="pt-2">
                  <h3 className="font-semibold text-slate-800 dark:text-slate-200 mb-2">
                    Matching Lab Events ({matchingEvents.length})
                  </h3>
                  <div className="border border-slate-200 dark:border-slate-800 rounded-lg divide-y divide-slate-100 dark:divide-slate-800 max-h-48 overflow-y-auto">
                    {matchingEvents.map((evt) => (
                      <div
                        key={evt.id}
                        className="px-3 py-2 flex items-center justify-between gap-3 font-mono text-[11px]"
                      >
                        <span className="text-slate-500 dark:text-slate-400 tabular-nums shrink-0">
                          {evt.timestamp.slice(11)}
                        </span>
                        <span className="text-slate-900 dark:text-slate-100 truncate">
                          {evt.host} · {evt.eventCode} · {evt.user} ({evt.srcIp})
                        </span>
                        <span className="text-slate-600 dark:text-slate-400 shrink-0">
                          {evt.action}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div className="space-y-4 border-t lg:border-t-0 lg:border-l border-slate-100 dark:border-slate-800 pt-4 lg:pt-0 lg:pl-6">
              <div>
                <h3 className="font-semibold text-slate-800 dark:text-slate-200 mb-1.5 flex items-center gap-1.5">
                  <ShieldCheck className="w-4 h-4 text-emerald-600" aria-hidden="true" />
                  Hardening &amp; Mitigation
                </h3>
                <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
                  {selectedTechnique.mitigation}
                </p>
              </div>

              <div>
                <h3 className="font-semibold text-slate-800 dark:text-slate-200 mb-1.5">
                  Linked Detection Rules
                </h3>
                {linkedRules.length > 0 ? (
                  <ul className="space-y-2">
                    {linkedRules.map((rule) => (
                      <li
                        key={rule.id}
                        className="p-2.5 border border-slate-200 dark:border-slate-800 rounded-md bg-slate-50 dark:bg-slate-950/50"
                      >
                        <div className="font-medium text-slate-900 dark:text-slate-100">
                          {rule.name}
                        </div>
                        <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                          {rule.schedule}
                        </div>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-slate-500 dark:text-slate-400">
                    No active Splunk rule yet. Recommended for Phase 2 Sysmon expansion.
                  </p>
                )}
              </div>
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
