import { Check, Copy, Download, Play, PlusCircle } from 'lucide-react';
import { useMemo, useState } from 'react';
import {
  parseRawLogLine,
  PYTHON_LOG_PROCESSOR_SCRIPT,
} from '../utils/pythonLogProcessor';
import { downloadTextFile } from '../utils/reportExporter';

interface PythonProcessorViewProps {
  onIngestNormalizedLog: (rawLine: string) => void;
}

const SAMPLE_PRESETS = [
  {
    label: 'Windows 4625 Failed RDP',
    line: '2026-11-27T09:12:02Z DC01.lab.local Microsoft-Windows-Security-Auditing: EventCode=4625 LogonType=10 AccountName=svc_backup SourceNetworkAddress=185.220.101.42 SubStatus=0xC000006A',
  },
  {
    label: 'Windows 4688 Encoded PowerShell',
    line: '2026-11-27T10:15:30Z DC01.lab.local Microsoft-Windows-Security-Auditing: EventCode=4688 SubjectUserName=svc_backup NewProcessName=powershell.exe CommandLine="powershell.exe -NoP -W Hidden -EncodedCommand JABjAGwAaQBlAG4AdAA="',
  },
  {
    label: 'Linux SSH Brute Force',
    line: 'Nov 27 09:40:03 linux-web01 sshd[5821]: Failed password for root from 198.51.100.77 port 44102 ssh2',
  },
  {
    label: 'Linux Sudo Root Escalation',
    line: 'Nov 27 09:43:05 linux-web01 sudo: devuser : TTY=pts/1 ; PWD=/home/devuser ; USER=root ; COMMAND=/bin/bash',
  },
];

export function PythonProcessorView({ onIngestNormalizedLog }: PythonProcessorViewProps) {
  const [rawInput, setRawInput] = useState(SAMPLE_PRESETS[0].line);
  const [copiedCode, setCopiedCode] = useState(false);
  const [ingestedNotice, setIngestedNotice] = useState('');

  const parsedResult = useMemo(() => parseRawLogLine(rawInput), [rawInput]);

  const handleCopyScript = async () => {
    await navigator.clipboard.writeText(PYTHON_LOG_PROCESSOR_SCRIPT);
    setCopiedCode(true);
    setTimeout(() => setCopiedCode(false), 1800);
  };

  const handleIngest = () => {
    if (!rawInput.trim()) return;
    onIngestNormalizedLog(rawInput);
    setIngestedNotice(
      `Ingested into index=${parsedResult.normalizedEvent.index} (${parsedResult.normalizedEvent.eventCode})`
    );
    setTimeout(() => setIngestedNotice(''), 3000);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Python Log Processing Pipeline
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Parse heterogeneous Windows EVTX and Linux syslog records into Splunk HEC JSON with MITRE ATT&amp;CK enrichment.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={handleCopyScript}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
          >
            {copiedCode ? (
              <Check className="w-3.5 h-3.5 text-emerald-600" aria-hidden="true" />
            ) : (
              <Copy className="w-3.5 h-3.5" aria-hidden="true" />
            )}
            {copiedCode ? 'Copied Python Script' : 'Copy log_processor.py'}
          </button>

          <button
            type="button"
            onClick={() =>
              downloadTextFile('log_processor.py', PYTHON_LOG_PROCESSOR_SCRIPT, 'text/x-python')
            }
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-slate-900 dark:bg-sky-600 rounded-lg hover:bg-slate-800 dark:hover:bg-sky-500 transition-colors whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            Download log_processor.py
          </button>
        </div>
      </div>

      {/* Interactive Parser Sandbox */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-100 dark:border-slate-800">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Interactive Regex Extraction &amp; HEC Normalization Workbench
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Select a sample telemetry line or edit the input to inspect real-time regex field parsing and JSON output
            </p>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {SAMPLE_PRESETS.map((preset) => (
              <button
                key={preset.label}
                type="button"
                onClick={() => setRawInput(preset.line)}
                className={`px-2.5 py-1.5 text-xs font-medium rounded-md border transition-colors whitespace-nowrap ${
                  rawInput === preset.line
                    ? 'bg-slate-900 text-white border-slate-900 dark:bg-sky-600 dark:border-sky-600'
                    : 'bg-slate-50 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-700'
                }`}
              >
                {preset.label}
              </button>
            ))}
          </div>
        </div>

        <div className="mt-4 space-y-4">
          <div>
            <div className="flex items-center justify-between mb-1.5">
              <label
                htmlFor="raw-python-input"
                className="text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                Raw Input Log Line
              </label>
              <span className="text-xs font-mono text-sky-700 dark:text-sky-400">
                Matched: {parsedResult.matchedRule}
              </span>
            </div>
            <textarea
              id="raw-python-input"
              rows={2}
              value={rawInput}
              onChange={(e) => setRawInput(e.target.value)}
              className="w-full p-3 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-600"
            />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <Play className="w-3.5 h-3.5 text-emerald-600" aria-hidden="true" />
              Live Python regex normalization active
              {ingestedNotice && (
                <span className="text-emerald-700 dark:text-emerald-400 font-medium ml-2">
                  · {ingestedNotice}
                </span>
              )}
            </div>

            <button
              type="button"
              onClick={handleIngest}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-sky-700 hover:bg-sky-600 rounded-lg transition-colors whitespace-nowrap"
            >
              <PlusCircle className="w-3.5 h-3.5" aria-hidden="true" />
              Send Normalized Event to Splunk Index
            </button>
          </div>

          {/* Two-Column Parsed Fields vs HEC JSON */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 pt-2">
            <div>
              <h3 className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2">
                Extracted Fields (Regex Group Captures)
              </h3>
              <div className="border border-slate-200 dark:border-slate-800 rounded-lg divide-y divide-slate-100 dark:divide-slate-800">
                {Object.entries(parsedResult.extractedFields).map(([k, v]) => (
                  <div
                    key={k}
                    className="flex items-center justify-between px-3.5 py-2 text-xs"
                  >
                    <span className="font-mono text-slate-500 dark:text-slate-400">{k}</span>
                    <span className="font-mono font-medium text-slate-900 dark:text-slate-100 text-right break-all ml-4">
                      {v}
                    </span>
                  </div>
                ))}
              </div>
            </div>

            <div>
              <h3 className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2">
                Splunk HEC JSON Payload Output
              </h3>
              <pre className="p-3.5 text-[11px] font-mono leading-relaxed bg-slate-950 text-slate-100 rounded-lg overflow-x-auto max-h-64">
                {JSON.stringify(parsedResult.hecPayload, null, 2)}
              </pre>
            </div>
          </div>
        </div>
      </section>

      {/* Complete Python Script Reference */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6">
        <div className="pb-3 border-b border-slate-100 dark:border-slate-800">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Production Pipeline Script: log_processor.py
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Standard-library Python 3 script implementing regex normalization, MITRE mapping, and Splunk HEC batch ingestion
          </p>
        </div>

        <pre className="mt-4 p-4 text-[11px] font-mono leading-relaxed bg-slate-950 text-slate-100 rounded-lg overflow-x-auto max-h-[420px]">
          {PYTHON_LOG_PROCESSOR_SCRIPT}
        </pre>
      </section>
    </div>
  );
}
