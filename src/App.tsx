import {
  Activity,
  FileSearch,
  GitBranch,
  LayoutDashboard,
  Menu,
  Moon,
  SearchCode,
  Shield,
  Sun,
  Terminal,
  X,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { ArchitectureAndReportView } from './components/ArchitectureAndReportView';
import { InvestigationsView } from './components/InvestigationsView';
import { LabSimulatorView } from './components/LabSimulatorView';
import { MitreMatrixView } from './components/MitreMatrixView';
import { OverviewDashboard } from './components/OverviewDashboard';
import { PythonProcessorView } from './components/PythonProcessorView';
import { SplunkSearchView } from './components/SplunkSearchView';
import {
  ARCHITECTURE_NODES,
  DETECTION_RULES,
  generateScenarioEvents,
  INITIAL_ALERTS,
  INITIAL_LOG_EVENTS,
  MITRE_TECHNIQUES,
} from './data/labDataset';
import { RawLogEvent, ScenarioType, SecurityAlert } from './types/siem';
import { parseRawLogLine } from './utils/pythonLogProcessor';
import { buildFullTechnicalReport, downloadTextFile } from './utils/reportExporter';

type NavTab =
  | 'dashboard'
  | 'simulator'
  | 'python'
  | 'splunk'
  | 'mitre'
  | 'investigations'
  | 'architecture';

const NAV_ITEMS: { id: NavTab; label: string; icon: typeof LayoutDashboard }[] = [
  { id: 'dashboard', label: 'Monitoring Dashboard', icon: LayoutDashboard },
  { id: 'simulator', label: 'Lab & Log Simulator', icon: Activity },
  { id: 'python', label: 'Python Log Processor', icon: Terminal },
  { id: 'splunk', label: 'Splunk SPL & Rules', icon: SearchCode },
  { id: 'mitre', label: 'MITRE ATT&CK Matrix', icon: Shield },
  { id: 'investigations', label: 'Investigations & Alerts', icon: FileSearch },
  { id: 'architecture', label: 'Architecture & Report', icon: GitBranch },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('dashboard');
  const [darkMode, setDarkMode] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [events, setEvents] = useState<RawLogEvent[]>(INITIAL_LOG_EVENTS);
  const [alerts, setAlerts] = useState<SecurityAlert[]>(INITIAL_ALERTS);
  const [selectedAlertId, setSelectedAlertId] = useState<string>(INITIAL_ALERTS[0].id);
  const [splQueryDraft, setSplQueryDraft] = useState<string>(DETECTION_RULES[0].splQuery);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
  }, [darkMode]);

  const handleSimulateScenario = (scenario: ScenarioType) => {
    const { events: newEvents, generatedAlert } = generateScenarioEvents(scenario);
    setEvents((prev) => [...prev, ...newEvents]);
    if (generatedAlert) {
      setAlerts((prev) => [generatedAlert, ...prev]);
    }
  };

  const handleInjectCustomRawLog = (rawLine: string) => {
    const parsed = parseRawLogLine(rawLine, events.length + 3000);
    setEvents((prev) => [...prev, parsed.normalizedEvent]);
  };

  const handleResetLab = () => {
    setEvents(INITIAL_LOG_EVENTS);
    setAlerts(INITIAL_ALERTS);
    setSelectedAlertId(INITIAL_ALERTS[0].id);
  };

  const handleInspectAlert = (alertId: string) => {
    setSelectedAlertId(alertId);
    setActiveTab('investigations');
  };

  const handleRunSplQuery = (spl: string) => {
    setSplQueryDraft(spl);
    setActiveTab('splunk');
  };

  const handleUpdateAlert = (updated: SecurityAlert) => {
    setAlerts((prev) => prev.map((a) => (a.id === updated.id ? updated : a)));
  };

  const activeNavLabel = NAV_ITEMS.find((n) => n.id === activeTab)?.label ?? 'Dashboard';

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {/* Mobile Sidebar Backdrop */}
      {mobileNavOpen && (
        <div
          className="fixed inset-0 bg-slate-900/50 z-30 lg:hidden"
          onClick={() => setMobileNavOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Left Sidebar Navigation */}
      <aside
        className={`fixed lg:sticky top-0 left-0 z-40 h-screen w-64 shrink-0 bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800 flex flex-col justify-between transition-transform duration-200 ${
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'
        }`}
      >
        <div>
          <div className="h-16 px-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
            <span className="text-base font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap">
              SIEM Threat Lab
            </span>
            <button
              type="button"
              onClick={() => setMobileNavOpen(false)}
              className="lg:hidden p-1.5 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100"
              aria-label="Close navigation"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <nav className="p-3 space-y-1" aria-label="SIEM Lab Sections">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setActiveTab(item.id);
                    setMobileNavOpen(false);
                  }}
                  className={`w-full flex items-center gap-3 px-3 py-2.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap ${
                    isActive
                      ? 'bg-slate-900 text-white dark:bg-sky-600 dark:text-white'
                      : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                  <span className="truncate">{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        {/* Sidebar Footer: Quick Theme Switch */}
        <div className="p-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Lab Mode
          </span>
          <button
            type="button"
            onClick={() => setDarkMode((prev) => !prev)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-md transition-colors whitespace-nowrap"
          >
            {darkMode ? (
              <>
                <Sun className="w-3.5 h-3.5" aria-hidden="true" />
                Light
              </>
            ) : (
              <>
                <Moon className="w-3.5 h-3.5" aria-hidden="true" />
                Dark
              </>
            )}
          </button>
        </div>
      </aside>

      {/* Main Content Shell */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar Contract: Breadcrumb + 1 Primary Action */}
        <header className="h-16 bg-white dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800 px-6 flex items-center justify-between gap-8 sticky top-0 z-20">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              className="lg:hidden p-1.5 -ml-1.5 text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white"
              aria-label="Open navigation"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 truncate">
              <span className="whitespace-nowrap">Security Monitoring Lab</span>
              <span aria-hidden="true">/</span>
              <span className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                {activeNavLabel}
              </span>
            </div>
          </div>

          <div className="shrink-0">
            <button
              type="button"
              onClick={() =>
                downloadTextFile(
                  'SIEM_Threat_Detection_Lab_Report.md',
                  buildFullTechnicalReport(events, DETECTION_RULES, alerts)
                )
              }
              className="px-4 py-2 text-xs font-medium text-white bg-slate-900 dark:bg-sky-600 rounded-lg hover:bg-slate-800 dark:hover:bg-sky-500 transition-colors whitespace-nowrap shrink-0"
            >
              Export Technical Report
            </button>
          </div>
        </header>

        <main className="flex-1 p-6 lg:p-8 max-w-[1400px] w-full mx-auto">
          {activeTab === 'dashboard' && (
            <OverviewDashboard
              events={events}
              alerts={alerts}
              techniques={MITRE_TECHNIQUES}
              onInspectAlert={handleInspectAlert}
              onRunSplQuery={handleRunSplQuery}
            />
          )}

          {activeTab === 'simulator' && (
            <LabSimulatorView
              events={events}
              onSimulateScenario={handleSimulateScenario}
              onInjectCustomRawLog={handleInjectCustomRawLog}
              onResetLab={handleResetLab}
            />
          )}

          {activeTab === 'python' && (
            <PythonProcessorView onIngestNormalizedLog={handleInjectCustomRawLog} />
          )}

          {activeTab === 'splunk' && (
            <SplunkSearchView
              events={events}
              rules={DETECTION_RULES}
              initialQuery={splQueryDraft}
            />
          )}

          {activeTab === 'mitre' && (
            <MitreMatrixView
              techniques={MITRE_TECHNIQUES}
              events={events}
              rules={DETECTION_RULES}
              onRunSplQuery={handleRunSplQuery}
            />
          )}

          {activeTab === 'investigations' && (
            <InvestigationsView
              alerts={alerts}
              events={events}
              selectedAlertId={selectedAlertId}
              onSelectAlert={setSelectedAlertId}
              onUpdateAlert={handleUpdateAlert}
            />
          )}

          {activeTab === 'architecture' && (
            <ArchitectureAndReportView
              nodes={ARCHITECTURE_NODES}
              events={events}
              rules={DETECTION_RULES}
              alerts={alerts}
            />
          )}
        </main>
      </div>
    </div>
  );
}
