import { lazy, Suspense, useCallback, useEffect, useRef, useState } from 'react';
import axios from 'axios';
import {
  AlertTriangle,
  ArrowRight,
  Bell,
  CheckCircle2,
  FileSearch,
  LayoutDashboard,
  PanelLeftClose,
  PanelLeftOpen,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import AlertCard from './Components/AlertCard';
import AlertModal from './Components/AlertModal';
import BrandLogo from './Components/BrandLogo';
import CloudWatchLogsPanel from './Components/CloudWatchLogsPanel';
import LogTable from './Components/LogTable';
import SecurityHubPanel from './Components/SecurityHubPanel';
import { formatTimestamp, getSeverityLabel, SEVERITY_ORDER } from './utils/severity';

const ThreatChart = lazy(() => import('./Components/ThreatChart'));

const API = import.meta.env.VITE_API_URL || '/api';
const API_KEY = import.meta.env.VITE_API_KEY || '';

const apiClient = axios.create({
  baseURL: API,
  timeout: 10000,
  headers: API_KEY ? { 'X-API-Key': API_KEY } : undefined,
});

const NAV_GROUPS = [
  {
    label: 'Monitoring',
    items: [
      { id: 'overview', label: 'Overview', icon: LayoutDashboard },
      { id: 'guardduty', label: 'GuardDuty', icon: ShieldAlert },
      { id: 'securityhub', label: 'Security Hub', icon: ShieldCheck },
    ],
  },
  {
    label: 'Audit & Logs',
    items: [
      { id: 'cloudtrail', label: 'CloudTrail', icon: FileSearch },
      { id: 'cloudwatch', label: 'CloudWatch Logs', icon: Terminal },
    ],
  },
];

const ALL_NAV_ITEMS = NAV_GROUPS.flatMap((g) => g.items);

const LOG_GROUP_PRESETS = ['/aws/cloudtrail', '/aws/lambda/auth', '/aws/ec2/syslog'];

function StatBox({ label, value, tone, subtitle, onClick }) {
  return (
    <button
      type="button"
      className={`stat-box stat-box--${tone}`}
      onClick={onClick}
    >
      <div className="stat-box__top">
        <span className="stat-box__label">{label}</span>
        <span className="stat-box__indicator" />
      </div>
      <div className="stat-box__value">{value}</div>
      {subtitle && <div className="stat-box__sub">{subtitle}</div>}
    </button>
  );
}

function formatEndpointError(label, reason) {
  const detail = reason?.response?.data?.error || reason?.message || 'Request failed';
  return `${label}: ${detail}`;
}

export default function Dashboard() {
  const [findings, setFindings] = useState([]);
  const [logs, setLogs] = useState([]);
  const [securityHub, setSecurityHub] = useState([]);
  const [cwLogs, setCwLogs] = useState([]);
  const [cwGroup, setCwGroup] = useState('/aws/cloudtrail');
  const [cwMinutes, setCwMinutes] = useState(30);
  const [cwLoading, setCwLoading] = useState(false);

  const [mode, setMode] = useState('');
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const [lastUpdated, setLastUpdated] = useState('');

  const [activeNav, setActiveNav] = useState('overview');
  const [sidebarCollapsed, setSidebarCollapsed] = useState(() => {
    try {
      return localStorage.getItem('aws-sec-sidebar-collapsed') === 'true';
    } catch {
      return false;
    }
  });
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [alertModalOpen, setAlertModalOpen] = useState(false);
  const [selectedFinding, setSelectedFinding] = useState(null);

  const appliedCwQueryRef = useRef({ group: '/aws/cloudtrail', minutes: 30 });
  const inFlightRef = useRef(false);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const fetchCloudWatchLogs = useCallback(async (groupInput, minutesInput) => {
    const group = (groupInput ?? appliedCwQueryRef.current.group).trim() || '/aws/cloudtrail';
    const minutes = minutesInput ?? appliedCwQueryRef.current.minutes;
    appliedCwQueryRef.current = { group, minutes };
    setCwLoading(true);
    try {
      const res = await apiClient.get('/logs', {
        params: { group, minutes },
      });
      if (!mountedRef.current) return;
      setCwLogs(res.data.logs || []);
      setError('');
    } catch (err) {
      if (!mountedRef.current) return;
      setError(
        err?.response?.data?.error ||
          'Unable to query CloudWatch logs. Verify the backend connection.'
      );
    } finally {
      if (mountedRef.current) setCwLoading(false);
    }
  }, []);

  const fetchData = useCallback(async ({ silent = false } = {}) => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    if (!silent) setRefreshing(true);

    try {
      const { group, minutes } = appliedCwQueryRef.current;
      const results = await Promise.allSettled([
        apiClient.get('/health'),
        apiClient.get('/guardduty'),
        apiClient.get('/cloudtrail'),
        apiClient.get('/securityhub'),
        apiClient.get('/logs', { params: { group, minutes } }),
      ]);

      if (!mountedRef.current) return;

      const [healthRes, gdRes, ctRes, shRes, cwRes] = results;
      const failures = [];

      if (healthRes.status === 'fulfilled') {
        setMode(healthRes.value.data?.mode || '');
      } else {
        failures.push(formatEndpointError('Health', healthRes.reason));
      }

      if (gdRes.status === 'fulfilled') {
        setFindings(gdRes.value.data.findings || []);
      } else {
        failures.push(formatEndpointError('GuardDuty', gdRes.reason));
      }

      if (ctRes.status === 'fulfilled') {
        setLogs(ctRes.value.data.events || []);
      } else {
        failures.push(formatEndpointError('CloudTrail', ctRes.reason));
      }

      if (shRes.status === 'fulfilled') {
        setSecurityHub(shRes.value.data.findings || []);
      } else {
        failures.push(formatEndpointError('Security Hub', shRes.reason));
      }

      if (cwRes.status === 'fulfilled') {
        setCwLogs(cwRes.value.data.logs || []);
      } else {
        failures.push(formatEndpointError('CloudWatch Logs', cwRes.reason));
      }

      if (failures.length === results.length) {
        setError('Unable to reach the security API. Check that the backend server is running.');
      } else if (failures.length > 0) {
        setError(`Partial telemetry failure — ${failures.join(' · ')}`);
      } else {
        setError('');
      }

      if (failures.length < results.length) {
        setLastUpdated(new Date().toLocaleTimeString());
      }
    } finally {
      inFlightRef.current = false;
      if (mountedRef.current) {
        setLoading(false);
        setRefreshing(false);
      }
    }
  }, []);

  useEffect(() => {
    fetchData({ silent: true });
    const interval = setInterval(() => fetchData({ silent: true }), 30000);
    return () => clearInterval(interval);
  }, [fetchData]);

  const handleSendAlert = async (payload) => {
    const res = await apiClient.post('/alert', payload);
    return res.data;
  };

  const openAlertModal = (finding = null) => {
    setSelectedFinding(finding);
    setAlertModalOpen(true);
  };

  const toggleSidebar = () => {
    setSidebarCollapsed((prev) => {
      const next = !prev;
      try {
        localStorage.setItem('aws-sec-sidebar-collapsed', String(next));
      } catch {
        // Ignore storage errors in restricted environments
      }
      return next;
    });
  };

  const severityCounts = findings.reduce(
    (acc, f) => {
      const label = getSeverityLabel(f.severity);
      acc[label] = (acc[label] || 0) + 1;
      return acc;
    },
    { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }
  );

  const hubSeverityCounts = securityHub.reduce(
    (acc, f) => {
      const label = getSeverityLabel(f.severity);
      acc[label] = (acc[label] || 0) + 1;
      return acc;
    },
    { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }
  );

  const activeCount = findings.filter(
    (f) => String(f.status).toUpperCase() === 'ACTIVE'
  ).length;
  const archivedCount = findings.length - activeCount;

  const uniquePrincipals = new Set(logs.map((l) => l.username)).size;
  const uniqueSourceIps = new Set(logs.map((l) => l.source_ip)).size;
  const flaggedLogins = logs.filter((l) =>
    ['root', 'admin', 'unknown-user'].includes(String(l.username).toLowerCase())
  ).length;

  const cwErrorCount = cwLogs.filter((l) =>
    String(l.message).toUpperCase().includes('ERROR')
  ).length;
  const cwWarnCount = cwLogs.filter((l) =>
    String(l.message).toUpperCase().includes('WARN')
  ).length;

  const filteredFindings = findings.filter((f) => {
    if (statusFilter !== 'ALL' && String(f.status).toUpperCase() !== statusFilter) {
      return false;
    }
    if (severityFilter !== 'ALL' && getSeverityLabel(f.severity) !== severityFilter) {
      return false;
    }
    if (searchQuery.trim()) {
      const q = searchQuery.trim().toLowerCase();
      const hay = `${f.title} ${f.type} ${f.region}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const avgSeverity = findings.length
    ? (
        findings.reduce((sum, f) => sum + (Number(f.severity) || 0), 0) /
        findings.length
      ).toFixed(1)
    : '0.0';

  const topRegions = Object.entries(
    findings.reduce((acc, f) => {
      const region = f.region || 'unknown';
      acc[region] = (acc[region] || 0) + 1;
      return acc;
    }, {})
  )
    .sort((a, b) => b[1] - a[1])
    .slice(0, 4);

  const navCounts = {
    guardduty: activeCount,
    securityhub: securityHub.length,
    cloudtrail: logs.length,
    cloudwatch: cwLogs.length,
  };

  const jumpToSeverity = (sev) => {
    setSeverityFilter(sev);
    setActiveNav('guardduty');
  };

  const renderGuardDutyControls = (compact = false) => (
    <div className="gd-toolbar">
      {!compact && (
        <div className="search-box">
          <Search size={14} className="search-box__icon" />
          <input
            type="text"
            className="search-box__input"
            placeholder="Filter by title, type, or region..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
        </div>
      )}

      <div className="toolbar-filters">
        {!compact && (
          <div className="filter-group" role="tablist" aria-label="Severity filter">
            {['ALL', ...SEVERITY_ORDER].map((sev) => (
              <button
                key={sev}
                type="button"
                role="tab"
                aria-selected={severityFilter === sev}
                className={`filter-pill ${severityFilter === sev ? 'is-active' : ''}`}
                onClick={() => setSeverityFilter(sev)}
              >
                {sev === 'ALL' ? 'All Severities' : sev.charAt(0) + sev.slice(1).toLowerCase()}
              </button>
            ))}
          </div>
        )}

        <div className="filter-group" role="tablist" aria-label="Finding status filter">
          {['ALL', 'ACTIVE', 'ARCHIVED'].map((status) => (
            <button
              key={status}
              type="button"
              role="tab"
              aria-selected={statusFilter === status}
              className={`filter-pill ${statusFilter === status ? 'is-active' : ''}`}
              onClick={() => setStatusFilter(status)}
            >
              {status.charAt(0) + status.slice(1).toLowerCase()}
            </button>
          ))}
        </div>
      </div>
    </div>
  );

  return (
    <div className="console-shell">
      <header className="console-topbar">
        <div className="brand">
          <div className="brand__icon">
            <BrandLogo size={24} />
          </div>
          <div className="brand__text">
            <span className="brand__title">AWS Security Monitor</span>
            <span className="brand__divider">/</span>
            <span className="brand__section">
              {ALL_NAV_ITEMS.find((n) => n.id === activeNav)?.label}
            </span>
          </div>
          {mode && (
            <span className={`env-badge env-badge--${mode}`}>
              <span className="env-badge__dot" />
              {mode === 'aws' ? 'Live AWS' : 'Mock Data'}
            </span>
          )}
        </div>

        <div className="topbar-actions">
          <span className="sync-meta">
            Synced {lastUpdated || '—'} · 30s
          </span>
          <button
            type="button"
            className="btn-secondary btn-topbar"
            aria-label="Send Alert"
            title="Send Alert"
            onClick={() => openAlertModal(null)}
          >
            <Bell size={14} />
            <span className="btn-label">Send Alert</span>
          </button>
          <button
            type="button"
            className="btn-primary btn-topbar"
            aria-label="Refresh telemetry"
            title="Refresh"
            onClick={() => fetchData()}
            disabled={refreshing}
          >
            <RefreshCw size={14} className={refreshing ? 'spin' : ''} />
            <span className="btn-label">{refreshing ? 'Syncing' : 'Refresh'}</span>
          </button>
        </div>
      </header>

      <div className="console-body">
        <aside
          className={`console-sidebar ${sidebarCollapsed ? 'is-collapsed' : ''}`}
          aria-label="Security services navigation"
        >
          <div className="sidebar-top">
            <div className="sidebar-header">
              <span className="sidebar-section__label" aria-hidden={sidebarCollapsed}>
                Security Console
              </span>
              <button
                type="button"
                className="sidebar-toggle"
                onClick={toggleSidebar}
                title={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
                aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
                aria-expanded={!sidebarCollapsed}
              >
                {sidebarCollapsed ? <PanelLeftOpen size={16} /> : <PanelLeftClose size={16} />}
              </button>
            </div>

            <nav className="sidebar-nav">
              {NAV_GROUPS.map((group) => (
                <div key={group.label} className="nav-group">
                  <div className="nav-group__label" aria-hidden={sidebarCollapsed}>
                    <span className="nav-group__text">{group.label}</span>
                  </div>
                  {group.items.map((item) => {
                    const Icon = item.icon;
                    const badge = navCounts[item.id];
                    return (
                      <button
                        key={item.id}
                        type="button"
                        title={
                          sidebarCollapsed
                            ? typeof badge === 'number'
                              ? `${item.label} (${badge})`
                              : item.label
                            : undefined
                        }
                        aria-label={item.label}
                        className={`nav-item ${activeNav === item.id ? 'is-active' : ''}`}
                        onClick={() => setActiveNav(item.id)}
                      >
                        <span className="nav-item__left">
                          <Icon size={16} />
                          <span className="nav-item__label">{item.label}</span>
                        </span>
                        {typeof badge === 'number' && (
                          <>
                            <span className="nav-item__badge">{badge}</span>
                            <span
                              className="nav-item__mini-badge"
                              aria-hidden={!sidebarCollapsed}
                            >
                              {badge}
                            </span>
                          </>
                        )}
                      </button>
                    );
                  })}
                </div>
              ))}
            </nav>

            <div className="sidebar-posture" aria-hidden={sidebarCollapsed}>
              <div className="sidebar-posture__inner">
                <div className="posture-card">
                <div className="posture-card__title">Telemetry Posture</div>
                <div className="posture-row">
                  <span>Active Threats</span>
                  <span className="posture-val posture-val--danger">{activeCount}</span>
                </div>
                <div className="posture-row">
                  <span>Archived</span>
                  <span className="posture-val">{archivedCount}</span>
                </div>
                <div className="posture-row">
                  <span>Security Hub</span>
                  <span className="posture-val">{securityHub.length}</span>
                </div>
                <div className="posture-row">
                  <span>Login Events</span>
                  <span className="posture-val">{logs.length}</span>
                </div>
              </div>

              <div className="posture-card">
                <div className="posture-card__title">Monitored Regions</div>
                <div className="sidebar-regions">
                  {topRegions.length > 0 ? (
                    topRegions.map(([region, count]) => (
                      <span key={region} className="region-pill">
                        <span>{region}</span>
                        <span className="region-pill__count">{count}</span>
                      </span>
                    ))
                  ) : (
                    <span className="posture-empty">No region telemetry</span>
                  )}
                </div>
              </div>
              </div>
            </div>
          </div>
        </aside>

        <main className="console-main">
          {error && (
            <div className="error-banner" role="alert">
              <div className="error-banner__content">
                <AlertTriangle size={16} />
                <span>{error}</span>
              </div>
              <button
                type="button"
                className="btn-secondary btn-secondary--sm"
                onClick={() => fetchData()}
              >
                Retry
              </button>
            </div>
          )}

          {loading ? (
            <div className="loading-state">
              <RefreshCw size={22} className="spin" />
              <p>Loading AWS security telemetry...</p>
            </div>
          ) : (
            <div key={activeNav} className="workspace-view">
              {activeNav === 'overview' && (
                <div className="workspace-stack">
                  <section className="stats-grid" aria-label="Security summary metrics">
                    <StatBox
                      label="Total Findings"
                      value={findings.length}
                      tone="neutral"
                      subtitle={`${activeCount} active · ${archivedCount} archived`}
                      onClick={() => jumpToSeverity('ALL')}
                    />
                    <StatBox
                      label="Critical"
                      value={severityCounts.CRITICAL}
                      tone="critical"
                      subtitle="Severity 9.0–10.0"
                      onClick={() => jumpToSeverity('CRITICAL')}
                    />
                    <StatBox
                      label="High"
                      value={severityCounts.HIGH}
                      tone="high"
                      subtitle="Severity 7.0–8.9"
                      onClick={() => jumpToSeverity('HIGH')}
                    />
                    <StatBox
                      label="Medium"
                      value={severityCounts.MEDIUM}
                      tone="medium"
                      subtitle="Severity 4.0–6.9"
                      onClick={() => jumpToSeverity('MEDIUM')}
                    />
                    <StatBox
                      label="Low"
                      value={severityCounts.LOW}
                      tone="low"
                      subtitle="Severity 0.1–3.9"
                      onClick={() => jumpToSeverity('LOW')}
                    />
                  </section>

                  <section className="overview-grid">
                    <div className="panel panel--stretch">
                      <div className="panel__header">
                        <div className="panel__title-group">
                          <ShieldAlert size={16} className="panel__icon" />
                          <h2 className="panel__title">
                            GuardDuty Threat Feed ({filteredFindings.length})
                          </h2>
                        </div>
                        {renderGuardDutyControls(true)}
                      </div>
                      <div className="panel__body panel__body--fill">
                        {filteredFindings.length > 0 ? (
                          <div className="overview-findings-grid">
                            {filteredFindings.map((finding) => (
                              <AlertCard
                                key={finding.id}
                                {...finding}
                                onEscalate={openAlertModal}
                              />
                            ))}
                          </div>
                        ) : (
                          <div className="empty-state empty-state--with-icon">
                            <CheckCircle2 size={18} />
                            <span>No GuardDuty findings match the selected filter.</span>
                          </div>
                        )}
                      </div>
                      <div className="panel__footer">
                        <button
                          type="button"
                          className="link-btn"
                          onClick={() => setActiveNav('guardduty')}
                        >
                          <span>Open full GuardDuty triage</span>
                          <ArrowRight size={13} />
                        </button>
                      </div>
                    </div>

                    <div className="panel panel--stretch">
                      <div className="panel__header">
                        <h2 className="panel__title">Severity Distribution</h2>
                        <span className="panel__meta">
                          Avg {avgSeverity}/10 · {findings.length} total
                        </span>
                      </div>
                      <Suspense fallback={<div className="empty-state">Loading chart...</div>}>
                        <ThreatChart findings={findings} />
                      </Suspense>
                      {topRegions.length > 0 && (
                        <div className="region-strip">
                          <span className="region-strip__label">Affected Regions</span>
                          <div className="region-strip__items">
                            {topRegions.map(([region, count]) => (
                              <span key={region} className="region-pill">
                                <span>{region}</span>
                                <span className="region-pill__count">{count}</span>
                              </span>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  </section>

                  <section className="overview-bottom-grid">
                    <div className="panel panel--stretch">
                      <div className="panel__header">
                        <div className="panel__title-group">
                          <FileSearch size={16} className="panel__icon" />
                          <h2 className="panel__title">
                            CloudTrail — Recent Console Logins ({logs.length})
                          </h2>
                        </div>
                        <button
                          type="button"
                          className="link-btn"
                          onClick={() => setActiveNav('cloudtrail')}
                        >
                          <span>Full audit log</span>
                          <ArrowRight size={13} />
                        </button>
                      </div>
                      <LogTable logs={logs} />
                    </div>

                    <div className="panel panel--stretch">
                      <div className="panel__header">
                        <div className="panel__title-group">
                          <ShieldCheck size={16} className="panel__icon" />
                          <h2 className="panel__title">
                            Security Hub Posture ({securityHub.length})
                          </h2>
                        </div>
                        <button
                          type="button"
                          className="link-btn"
                          onClick={() => setActiveNav('securityhub')}
                        >
                          <span>View all</span>
                          <ArrowRight size={13} />
                        </button>
                      </div>
                      <SecurityHubPanel findings={securityHub} />
                    </div>
                  </section>

                  <section className="panel">
                    <div className="panel__header">
                      <div className="panel__title-group">
                        <Terminal size={16} className="panel__icon" />
                        <h2 className="panel__title">
                          CloudWatch Logs — {appliedCwQueryRef.current.group} ({cwLogs.length})
                        </h2>
                      </div>
                      <button
                        type="button"
                        className="link-btn"
                        onClick={() => setActiveNav('cloudwatch')}
                      >
                        <span>Open Logs Explorer</span>
                        <ArrowRight size={13} />
                      </button>
                    </div>
                    {cwLogs.length > 0 ? (
                      <div className="cw-preview-grid">
                        {cwLogs.slice(0, 4).map((entry, idx) => (
                          <div
                            key={`${entry.timestamp}-${entry.log_stream}-${idx}`}
                            className={`log-entry ${
                              String(entry.message).toUpperCase().includes('ERROR')
                                ? 'log-entry--error'
                                : String(entry.message).toUpperCase().includes('WARN')
                                ? 'log-entry--warn'
                                : ''
                            }`}
                          >
                            <div className="log-entry__meta">
                              <span>{entry.log_stream}</span>
                              <span>{formatTimestamp(entry.timestamp)}</span>
                            </div>
                            <pre className="log-entry__message">{entry.message}</pre>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <div className="empty-state">No recent CloudWatch log events.</div>
                    )}
                  </section>
                </div>
              )}

              {activeNav === 'guardduty' && (
                <div className="workspace-stack">
                  <section className="stats-grid">
                    <StatBox
                      label="Matching Findings"
                      value={filteredFindings.length}
                      tone="neutral"
                      subtitle={`${findings.length} total detections`}
                      onClick={() => setSeverityFilter('ALL')}
                    />
                    <StatBox
                      label="Critical"
                      value={severityCounts.CRITICAL}
                      tone="critical"
                      onClick={() => setSeverityFilter('CRITICAL')}
                    />
                    <StatBox
                      label="High"
                      value={severityCounts.HIGH}
                      tone="high"
                      onClick={() => setSeverityFilter('HIGH')}
                    />
                    <StatBox
                      label="Medium"
                      value={severityCounts.MEDIUM}
                      tone="medium"
                      onClick={() => setSeverityFilter('MEDIUM')}
                    />
                    <StatBox
                      label="Low"
                      value={severityCounts.LOW}
                      tone="low"
                      onClick={() => setSeverityFilter('LOW')}
                    />
                  </section>

                  <section className="panel">
                    <div className="panel__header panel__header--stack">
                      <div className="panel__title-group">
                        <ShieldAlert size={17} className="panel__icon" />
                        <div>
                          <h2 className="panel__title">
                            GuardDuty Threat Findings ({filteredFindings.length})
                          </h2>
                          <p className="panel__subtitle">
                            Filter, inspect, and escalate active threat detections via SNS.
                          </p>
                        </div>
                      </div>
                      {renderGuardDutyControls(false)}
                    </div>

                    <div className="findings-grid">
                      {filteredFindings.length > 0 ? (
                        filteredFindings.map((finding) => (
                          <AlertCard
                            key={finding.id}
                            {...finding}
                            onEscalate={openAlertModal}
                          />
                        ))
                      ) : (
                        <div className="empty-state empty-state--with-icon">
                          <CheckCircle2 size={18} />
                          <span>No findings match the active filters.</span>
                        </div>
                      )}
                    </div>
                  </section>
                </div>
              )}

              {activeNav === 'securityhub' && (
                <div className="workspace-stack">
                  <section className="stats-grid">
                    <StatBox
                      label="Active Hub Findings"
                      value={securityHub.length}
                      tone="neutral"
                      subtitle="WorkflowStatus: NEW"
                    />
                    <StatBox
                      label="Critical"
                      value={hubSeverityCounts.CRITICAL}
                      tone="critical"
                    />
                    <StatBox
                      label="High"
                      value={hubSeverityCounts.HIGH}
                      tone="high"
                    />
                    <StatBox
                      label="Medium"
                      value={hubSeverityCounts.MEDIUM}
                      tone="medium"
                    />
                    <StatBox
                      label="Low"
                      value={hubSeverityCounts.LOW}
                      tone="low"
                    />
                  </section>

                  <section className="panel">
                    <div className="panel__header">
                      <div className="panel__title-group">
                        <ShieldCheck size={17} className="panel__icon" />
                        <div>
                          <h2 className="panel__title">
                            AWS Security Hub Posture ({securityHub.length})
                          </h2>
                          <p className="panel__subtitle">
                            Active compliance and security posture checks aggregated by Security Hub.
                          </p>
                        </div>
                      </div>
                    </div>
                    <div className="hub-view">
                      <SecurityHubPanel findings={securityHub} />
                    </div>
                  </section>
                </div>
              )}

              {activeNav === 'cloudtrail' && (
                <div className="workspace-stack">
                  <section className="stats-grid stats-grid--4">
                    <StatBox
                      label="Login Events"
                      value={logs.length}
                      tone="neutral"
                      subtitle="EventName: ConsoleLogin"
                    />
                    <StatBox
                      label="Unique Principals"
                      value={uniquePrincipals}
                      tone="low"
                    />
                    <StatBox
                      label="Unique Source IPs"
                      value={uniqueSourceIps}
                      tone="medium"
                    />
                    <StatBox
                      label="Privileged / Unknown"
                      value={flaggedLogins}
                      tone="high"
                      subtitle="root, admin, unknown-user"
                    />
                  </section>

                  <section className="panel">
                    <div className="panel__header">
                      <div className="panel__title-group">
                        <FileSearch size={17} className="panel__icon" />
                        <div>
                          <h2 className="panel__title">
                            CloudTrail Console Login Audit ({logs.length})
                          </h2>
                          <p className="panel__subtitle">
                            Recent AWS Management Console sign-in events and source IP telemetry.
                          </p>
                        </div>
                      </div>
                    </div>
                    <LogTable logs={logs} />
                  </section>
                </div>
              )}

              {activeNav === 'cloudwatch' && (
                <div className="workspace-stack">
                  <section className="stats-grid stats-grid--4">
                    <StatBox
                      label="Stream Events"
                      value={cwLogs.length}
                      tone="neutral"
                      subtitle={appliedCwQueryRef.current.group}
                    />
                    <StatBox
                      label="Errors"
                      value={cwErrorCount}
                      tone="critical"
                    />
                    <StatBox
                      label="Warnings"
                      value={cwWarnCount}
                      tone="medium"
                    />
                    <StatBox
                      label="Lookback Window"
                      value={`${appliedCwQueryRef.current.minutes}m`}
                      tone="low"
                    />
                  </section>

                  <section className="panel">
                    <div className="panel__header">
                      <div className="panel__title-group">
                        <Terminal size={17} className="panel__icon" />
                        <div>
                          <h2 className="panel__title">CloudWatch Logs Explorer</h2>
                          <p className="panel__subtitle">
                            Query log streams by log group and lookback window.
                          </p>
                        </div>
                      </div>
                      <div className="preset-bar">
                        <span className="preset-bar__label">Presets:</span>
                        {LOG_GROUP_PRESETS.map((preset) => (
                          <button
                            key={preset}
                            type="button"
                            className={`filter-pill ${cwGroup === preset ? 'is-active' : ''}`}
                            onClick={() => {
                              setCwGroup(preset);
                              fetchCloudWatchLogs(preset, cwMinutes);
                            }}
                          >
                            {preset}
                          </button>
                        ))}
                      </div>
                    </div>
                    <CloudWatchLogsPanel
                      logs={cwLogs}
                      logGroup={cwGroup}
                      minutes={cwMinutes}
                      loading={cwLoading}
                      onChangeGroup={setCwGroup}
                      onChangeMinutes={setCwMinutes}
                      onFetchLogs={() => fetchCloudWatchLogs(cwGroup, cwMinutes)}
                    />
                  </section>
                </div>
              )}
            </div>
          )}
        </main>
      </div>

      <AlertModal
        isOpen={alertModalOpen}
        initialFinding={selectedFinding}
        onClose={() => setAlertModalOpen(false)}
        onSend={handleSendAlert}
      />
    </div>
  );
}
