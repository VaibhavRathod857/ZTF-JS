import { Fragment, useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import type { AuditEvent, AuditPage, AuditQuery, AuditStats, ObservedUserDetail, Policy } from "@ztfjs/sdk";
import { ApiError, api, session } from "./api";
import type { PdsStatus, Readiness, SecurityStatus } from "./api";
import {
  IconAudit, IconChevronDown, IconClose, IconConfig, IconDecisions, IconDevices,
  IconEvents, IconHealth, IconLogout, IconMenu, IconOverview, IconPolicies,
  IconRefresh, IconRisk, IconSessions, IconShield, IconUserCircle, IconUsers
} from "./icons";

// ------------------------------------------------------------------ navigation metadata
type PageId =
  | "overview" | "decisions" | "risk"
  | "users" | "devices" | "sessions"
  | "security" | "audit" | "policies"
  | "health" | "config";

interface NavItem {
  id: PageId;
  label: string;
  group: string;
  icon: (p: { size?: number }) => ReactNode;
}

const NAV_GROUPS: { label: string; items: Omit<NavItem, "group">[] }[] = [
  {
    label: "Monitoring",
    items: [
      { id: "overview", label: "Overview", icon: IconOverview },
      { id: "decisions", label: "Access Decisions", icon: IconDecisions },
      { id: "risk", label: "Risk Monitoring", icon: IconRisk }
    ]
  },
  {
    label: "Identity & Access",
    items: [
      { id: "users", label: "Users & Identity", icon: IconUsers },
      { id: "devices", label: "Devices", icon: IconDevices },
      { id: "sessions", label: "Sessions", icon: IconSessions }
    ]
  },
  {
    label: "Security",
    items: [
      { id: "security", label: "Security Events", icon: IconEvents },
      { id: "audit", label: "Audit Logs", icon: IconAudit },
      { id: "policies", label: "Policies", icon: IconPolicies }
    ]
  },
  {
    label: "System",
    items: [
      { id: "health", label: "Service Health", icon: IconHealth },
      { id: "config", label: "Configuration", icon: IconConfig }
    ]
  }
];

const NAV_FLAT: NavItem[] = NAV_GROUPS.flatMap((g) => g.items.map((it) => ({ ...it, group: g.label })));

// ------------------------------------------------------------------ helpers
interface Async<T> { data?: T; error?: ApiError; loading: boolean; updatedAt?: string; reload: () => void }

function useAsync<T>(fn: () => Promise<T>, deps: unknown[]): Async<T> {
  const [state, setState] = useState<{ data?: T; error?: ApiError; loading: boolean; updatedAt?: string }>({ loading: true });
  const [tick, setTick] = useState(0);
  useEffect(() => {
    let live = true;
    setState((s) => ({ ...s, loading: true, error: undefined }));
    fn().then(
      (data) => live && setState({ data, loading: false, updatedAt: new Date().toISOString() }),
      (e) => live && setState({ error: e instanceof ApiError ? e : new ApiError(0, "ERROR", String(e?.message ?? e)), loading: false })
    );
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);
  return { ...state, reload: useCallback(() => setTick((t) => t + 1), []) };
}

function Pill({ kind, children }: { kind: string; children: ReactNode }) {
  return <span className={`pill ${kind}`}>{children}</span>;
}

function Boundary<T>({ a, children, empty }: { a: Async<T>; children: (d: T) => ReactNode; empty?: (d: T) => boolean | string }) {
  if (a.loading && !a.data) return <div className="state">Loading data...</div>;
  if (a.error && !a.data) return (
    <div className="state err">
      {a.error.status === 401
        ? "Your admin key was rejected."
        : a.error.status === 403
          ? "Your key does not have permission for this view."
          : a.error.message}
      <div style={{ marginTop: 10 }}><button type="button" className="btn" onClick={a.reload}>Retry</button></div>
    </div>
  );
  if (a.data === undefined) return null;
  const e = empty?.(a.data);
  if (e) return <div className="state">{typeof e === "string" ? e : "No records available."}</div>;
  return <>{children(a.data)}</>;
}

const pct = (n: number, d: number) => (d === 0 ? "—" : `${Math.round((n / d) * 100)}%`);
const fmtTime = (iso: string) => new Date(iso).toLocaleString(undefined, {
  year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false
});
const fmtShortTime = (iso: string) => new Date(iso).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", hour12: false });
const fmtUptime = (s: number) => (s < 120 ? `${s}s` : s < 7200 ? `${Math.round(s / 60)}m` : `${(s / 3600).toFixed(1)}h`);
const shortId = (id: string, head = 12) => (id.length > head + 3 ? `${id.slice(0, head)}...` : id);

function eventSeverity(e: AuditEvent): { kind: string; label: string } {
  const rc = e.reasonCode ?? "";
  if (e.riskLevel === "critical" || rc === "CRITICAL_RISK" || rc === "BRUTE_FORCE_LOCKOUT" || rc === "CREDENTIAL_STUFFING") {
    return { kind: "critical", label: "CRITICAL" };
  }
  if (
    e.riskLevel === "high" ||
    rc === "DENY_DEVICE_REVOKED" ||
    rc === "DENY_TOKEN_REVOKED" ||
    rc === "SESSION_CONTEXT_CHANGED" ||
    rc === "DEVICE_SUSPICIOUS" ||
    rc === "CSRF_REJECTED" ||
    rc === "XSS_DETECTED"
  ) {
    return { kind: "high", label: "HIGH" };
  }
  if (
    e.riskLevel === "medium" ||
    e.decision === "DENY" ||
    rc === "LOGIN_FAILED" ||
    rc === "MFA_FAILED" ||
    rc === "STEP_UP_FAILED" ||
    rc === "STEP_UP_GRANT_REJECTED" ||
    rc === "DEVICE_APPROVAL_FAILED" ||
    rc === "DEVICE_OTP_FAILED" ||
    rc === "DEVICE_OTP_EXPIRED" ||
    rc === "AUTHENTICATION_FAILED"
  ) {
    return { kind: "medium", label: "MEDIUM" };
  }
  return { kind: "info", label: "INFO" };
}

function useAction(reload: () => void) {
  const [err, setErr] = useState<string>();
  const act = async (fn: () => Promise<unknown>) => {
    setErr(undefined);
    try { await fn(); reload(); }
    catch (e) {
      const ex = e as ApiError;
      setErr(ex.status === 403 ? "Your key is read-only (auditor); this action requires an admin key." : ex.message);
    }
  };
  return { act, banner: err ? <div className="banner bad" role="alert">{err}</div> : null };
}

// ------------------------------------------------------------------ login screen
function Login({ onDone }: { onDone: () => void }) {
  const keyId = useId();
  const [key, setKey] = useState("");
  const [err, setErr] = useState<string>();
  const [busy, setBusy] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(undefined);
    session.set(key.trim());
    try { await api.status(); onDone(); }
    catch (ex) {
      session.clear();
      setErr(ex instanceof ApiError ? (ex.status === 401 ? "That key was not accepted." : ex.message) : "Unexpected error");
    } finally { setBusy(false); }
  };

  return (
    <div className="login-page">
      <form className="login-card" onSubmit={submit}>
        <div className="login-brand">
          <span className="brand-mark"><IconShield size={16} /></span>
          <div>
            <strong>ZTF-JS</strong>
            <span>Zero Trust Security Console</span>
          </div>
        </div>
        <div className="login-body">
          <h1>Console Sign In</h1>
          <p className="sub">Authenticate with an administrator or read-only auditor key.</p>
          {err && <div className="banner bad" role="alert">{err}</div>}
          <label htmlFor={keyId}>Admin or auditor API key</label>
          <input
            id={keyId}
            type="password"
            autoComplete="off"
            value={key}
            onChange={(e) => setKey(e.target.value)}
            autoFocus
            required
          />
          <button type="submit" className="btn primary" disabled={busy || !key.trim()}>
            {busy ? "Verifying key..." : "Sign in"}
          </button>
          <p className="login-note">
            The key is stored in sessionStorage for this browser tab only and transmitted exclusively to the Policy Decision Service via the same-origin proxy. Authorization is enforced server-side.
          </p>
        </div>
      </form>
    </div>
  );
}

// ------------------------------------------------------------------ trend chart (pure SVG, real data)
function DecisionTrendChart({ items, minutes, total }: { items: AuditEvent[]; minutes: number; total: number }) {
  const bucketCount = 12;
  const { buckets, maxVal } = useMemo(() => {
    const now = Date.now();
    const start = now - minutes * 60_000;
    const step = (minutes * 60_000) / bucketCount;
    const list = Array.from({ length: bucketCount }, (_, i) => ({
      startMs: start + i * step,
      allow: 0,
      deny: 0
    }));
    for (const ev of items) {
      const ts = Date.parse(ev.timestamp);
      if (Number.isNaN(ts) || ts < start) continue;
      const idx = Math.min(bucketCount - 1, Math.max(0, Math.floor((ts - start) / step)));
      if (ev.decision === "ALLOW") list[idx]!.allow += 1;
      else if (ev.decision === "DENY") list[idx]!.deny += 1;
    }
    const m = Math.max(1, ...list.map((b) => b.allow + b.deny));
    return { buckets: list, maxVal: m };
  }, [items, minutes]);

  const W = 640, H = 196, padL = 36, padR = 12, padT = 14, padB = 28;
  const chartW = W - padL - padR;
  const chartH = H - padT - padB;
  const barSlot = chartW / bucketCount;
  const barW = Math.max(10, Math.min(30, barSlot * 0.62));
  const yTicks = [0, Math.ceil(maxVal / 2), maxVal];
  const labelEvery = 3;

  return (
    <figure style={{ margin: 0 }}>
      <svg
        className="trend-svg"
        viewBox={`0 0 ${W} ${H}`}
        role="img"
        aria-label={`Stacked bar chart of ${items.length} recent access decisions across ${bucketCount} intervals`}
      >
        {yTicks.map((t, i) => {
          const y = padT + chartH - (t / maxVal) * chartH;
          return (
            <g key={`${t}-${i}`}>
              <line x1={padL} x2={W - padR} y1={y} y2={y} stroke="#E1E5EA" strokeWidth={1} />
              <text x={padL - 8} y={y + 4} textAnchor="end" fill="#68717D" fontSize={11}>{t}</text>
            </g>
          );
        })}
        {buckets.map((b, i) => {
          const x = padL + i * barSlot + (barSlot - barW) / 2;
          const allowH = (b.allow / maxVal) * chartH;
          const denyH = (b.deny / maxVal) * chartH;
          const allowY = padT + chartH - allowH;
          const denyY = allowY - denyH;
          const label = fmtShortTime(new Date(b.startMs).toISOString());
          return (
            <g key={b.startMs}>
              <title>{`${label} — Allow: ${b.allow}, Deny: ${b.deny}`}</title>
              {b.allow > 0 && <rect x={x} y={allowY} width={barW} height={Math.max(1, allowH)} fill="#237A57" />}
              {b.deny > 0 && <rect x={x} y={denyY} width={barW} height={Math.max(1, denyH)} fill="#B33A3A" />}
              {(i % labelEvery === 0 || i === bucketCount - 1) && (
                <text x={x + barW / 2} y={H - 8} textAnchor="middle" fill="#68717D" fontSize={10.5}>{label}</text>
              )}
            </g>
          );
        })}
      </svg>
      <figcaption className="row" style={{ marginTop: 8, justifyContent: "space-between", fontSize: 12, color: "var(--text-secondary)" }}>
        <div className="chart-legend">
          <span><i className="legend-swatch" style={{ background: "#237A57" }} />Allow</span>
          <span><i className="legend-swatch" style={{ background: "#B33A3A" }} />Deny</span>
        </div>
        <span>
          {total > items.length ? `Showing ${items.length} most recent of ${total} decisions in window` : `${items.length} decisions in window`}
        </span>
      </figcaption>
    </figure>
  );
}

// ------------------------------------------------------------------ overview
function Overview({ onNavigate }: { onNavigate: (page: PageId) => void }) {
  const [minutes, setMinutes] = useState(60);
  const stats = useAsync(() => api.stats(minutes), [minutes]);
  const trend = useAsync(() => api.audit({
    eventType: "decision",
    from: new Date(Date.now() - minutes * 60_000).toISOString(),
    page: 1,
    pageSize: 200
  }), [minutes]);
  const activeSessions = useAsync(() => api.sessions({ revoked: "false", page: 1, pageSize: 1 }), []);
  const recentSec = useAsync(() => api.audit({ eventType: "security", page: 1, pageSize: 6 }), []);
  const pdsStatus = useAsync<PdsStatus>(() => api.status(), []);
  const readiness = useAsync<Readiness>(() => api.readiness(), []);
  const secStatus = useAsync<SecurityStatus>(() => api.securityStatus(), []);

  const refreshAll = () => {
    stats.reload();
    trend.reload();
    activeSessions.reload();
    recentSec.reload();
    pdsStatus.reload();
    readiness.reload();
    secStatus.reload();
  };

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Security Overview</h1>
          <p className="page-subtitle">Real-time application security monitoring</p>
        </div>
        <div className="page-header-actions">
          {stats.updatedAt && <span className="updated-note tabular">Last updated {fmtTime(stats.updatedAt)}</span>}
          <select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))} aria-label="Time window">
            <option value={15}>Last 15 minutes</option>
            <option value={60}>Last hour</option>
            <option value={1440}>Last 24 hours</option>
            <option value={10080}>Last 7 days</option>
          </select>
          <button type="button" className="btn" onClick={refreshAll}>
            <IconRefresh size={14} /> Refresh
          </button>
        </div>
      </div>

      <Boundary a={stats} empty={(s: AuditStats) => s.total === 0 && "No access decisions recorded in the selected window."}>
        {(s) => {
          const highRisk = s.byRiskLevel.high + s.byRiskLevel.critical;
          const activeCount = activeSessions.data?.total;
          return (
            <>
              {/* First 4 .stat elements preserve smoke-test ordering: total, allow, deny, cache hit */}
              <div className="metrics-row">
                <div className="stat">
                  <span className="stat-label">Total decisions</span>
                  <b>{s.total}</b>
                  <span className="stat-sub">Persisted in window</span>
                </div>
                <div className="stat stat-ok">
                  <span className="stat-label">Allowed requests</span>
                  <b>{s.allow}</b>
                  <span className="stat-sub">{pct(s.allow, s.total)} of decisions</span>
                </div>
                <div className="stat stat-bad">
                  <span className="stat-label">Denied requests</span>
                  <b>{s.deny}</b>
                  <span className="stat-sub">{pct(s.deny, s.total)} of decisions</span>
                </div>
                <div className="stat stat-neutral">
                  <span className="stat-label">Cache hit rate</span>
                  <b>{pct(s.cacheHits, s.total)}</b>
                  <span className="stat-sub tabular">{s.cacheHits} cached decisions</span>
                </div>
                <div className="stat">
                  <span className="stat-label">Active sessions</span>
                  <b>{activeSessions.error ? "—" : activeCount !== undefined ? activeCount : "—"}</b>
                  <span className="stat-sub">{activeSessions.error ? "Unavailable" : activeSessions.loading && !activeSessions.data ? "Loading..." : "Live in security store"}</span>
                </div>
                <div className="stat stat-warn">
                  <span className="stat-label">High-risk events</span>
                  <b>{highRisk}</b>
                  <span className="stat-sub tabular">{s.byRiskLevel.high} high · {s.byRiskLevel.critical} critical</span>
                </div>
              </div>

              <div className="overview-grid-2">
                <section className="panel">
                  <div className="panel-header">
                    <h2 className="panel-title">Access decision trend</h2>
                    <span className="panel-meta">Allow vs. deny over selected window</span>
                  </div>
                  <div className="panel-body">
                    <Boundary a={trend} empty={(p) => p.items.length === 0 && "No decision timestamps available for this window."}>
                      {(p) => <DecisionTrendChart items={p.items} minutes={minutes} total={p.total} />}
                    </Boundary>
                  </div>
                </section>

                <section className="panel">
                  <div className="panel-header">
                    <h2 className="panel-title">Risk distribution</h2>
                    <span className="panel-meta tabular">{s.total} assessed</span>
                  </div>
                  <div className="panel-body">
                    <div className="risk-list">
                      {([
                        ["Low", s.byRiskLevel.low, "#237A57"],
                        ["Medium", s.byRiskLevel.medium, "#A66B16"],
                        ["High", s.byRiskLevel.high, "#C25E28"],
                        ["Critical", s.byRiskLevel.critical, "#B33A3A"]
                      ] as const).map(([label, count, color]) => (
                        <div key={label}>
                          <div className="risk-row-head">
                            <span>{label}</span>
                            <span>{count} ({pct(count, s.total)})</span>
                          </div>
                          <div className="risk-track">
                            <i className="risk-fill" style={{ width: s.total ? `${(count / s.total) * 100}%` : "0%", background: color }} />
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </section>
              </div>

              <div className="overview-grid-3">
                <section className="panel">
                  <div className="panel-header">
                    <h2 className="panel-title">Recent security events</h2>
                    <button type="button" className="btn link-btn" onClick={() => onNavigate("security")}>View all</button>
                  </div>
                  <div className="panel-body-flush">
                    <Boundary a={recentSec} empty={(p) => p.items.length === 0 && "No security events recorded."}>
                      {(p) => (
                        <div className="tablewrap" tabIndex={0} role="region" aria-label="Recent security events">
                          <table>
                            <thead>
                              <tr>
                                <th scope="col">Time</th>
                                <th scope="col">Severity</th>
                                <th scope="col">Event</th>
                                <th scope="col">Principal</th>
                              </tr>
                            </thead>
                            <tbody>
                              {p.items.map((ev, i) => {
                                const sev = eventSeverity(ev);
                                return (
                                  <tr key={ev.requestId + i}>
                                    <td className="nowrap tabular muted">{fmtShortTime(ev.timestamp)}</td>
                                    <td><Pill kind={sev.kind}>{sev.label}</Pill></td>
                                    <td className="wrap-cell">{ev.reasonCode ?? "—"}{ev.detail ? <span className="sub-line">{ev.detail}</span> : null}</td>
                                    <td className="id-cell">{ev.principalId ? shortId(ev.principalId, 14) : "—"}</td>
                                  </tr>
                                );
                              })}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </Boundary>
                  </div>
                </section>

                <section className="panel">
                  <div className="panel-header">
                    <h2 className="panel-title">Top protected resources</h2>
                    <button type="button" className="btn link-btn" onClick={() => onNavigate("decisions")}>Decisions</button>
                  </div>
                  <div className="panel-body-flush">
                    {s.topResources.length === 0 ? (
                      <div className="state">No resource activity in window.</div>
                    ) : (
                      <table>
                        <thead>
                          <tr><th scope="col">Resource</th><th scope="col" className="num">Requests</th></tr>
                        </thead>
                        <tbody>
                          {s.topResources.map((r) => (
                            <tr key={r.resource}>
                              <td className="mono">{r.resource}</td>
                              <td className="num">{r.count}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                    {s.topDeniedPrincipals.length > 0 && (
                      <>
                        <div className="panel-header" style={{ borderTop: "1px solid var(--border)" }}>
                          <h3 className="panel-title" style={{ fontSize: 13 }}>Most denied principals</h3>
                        </div>
                        <table>
                          <thead>
                            <tr><th scope="col">Principal</th><th scope="col" className="num">Denies</th></tr>
                          </thead>
                          <tbody>
                            {s.topDeniedPrincipals.map((r) => (
                              <tr key={r.principalId}>
                                <td className="id-cell" title={r.principalId}>{shortId(r.principalId, 18)}</td>
                                <td className="num">{r.count}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </>
                    )}
                  </div>
                </section>

                <section className="panel">
                  <div className="panel-header">
                    <h2 className="panel-title">Service status</h2>
                    <button type="button" className="btn link-btn" onClick={() => onNavigate("health")}>Details</button>
                  </div>
                  <div className="panel-body-flush">
                    <table>
                      <tbody>
                        <tr>
                          <td className="muted">PDS Readiness</td>
                          <td className="num">
                            {readiness.error ? <Pill kind="down">OFFLINE</Pill> : readiness.data ? <Pill kind={readiness.data.httpStatus === 200 ? "up" : "down"}>{readiness.data.status}</Pill> : "—"}
                          </td>
                        </tr>
                        <tr>
                          <td className="muted">Policies loaded</td>
                          <td className="num tabular">{pdsStatus.data ? `${pdsStatus.data.enabledPolicyCount} / ${pdsStatus.data.policyCount}` : "—"}</td>
                        </tr>
                        <tr>
                          <td className="muted">Audit store</td>
                          <td className="num">
                            {pdsStatus.data ? <><span className="muted" style={{ marginRight: 6 }}>{pdsStatus.data.audit.store}</span><Pill kind={pdsStatus.data.audit.status === "up" ? "up" : "down"}>{pdsStatus.data.audit.status}</Pill></> : "—"}
                          </td>
                        </tr>
                        <tr>
                          <td className="muted">Decision cache</td>
                          <td className="num">
                            {pdsStatus.data ? (pdsStatus.data.cache.enabled ? <Pill kind={pdsStatus.data.cache.status === "up" ? "up" : "down"}>{pdsStatus.data.cache.status}</Pill> : <Pill kind="neutral">Disabled</Pill>) : "—"}
                          </td>
                        </tr>
                        <tr>
                          <td className="muted">Security store</td>
                          <td className="num">
                            {secStatus.data ? <><span className="muted" style={{ marginRight: 6 }}>{secStatus.data.store}</span><Pill kind={secStatus.data.storeUp ? "up" : "down"}>{secStatus.data.storeUp ? "up" : "down"}</Pill></> : "—"}
                          </td>
                        </tr>
                        <tr>
                          <td className="muted">Uptime</td>
                          <td className="num tabular">{pdsStatus.data ? fmtUptime(pdsStatus.data.uptimeSeconds) : "—"}</td>
                        </tr>
                      </tbody>
                    </table>
                  </div>
                </section>
              </div>
            </>
          );
        }}
      </Boundary>
    </>
  );
}

// ------------------------------------------------------------------ audit / decisions / risk / security tables
function EventTable({ events, showCache = true }: { events: AuditEvent[]; showCache?: boolean }) {
  return (
    <div className="tablewrap" tabIndex={0} role="region" aria-label="Events table">
      <table className="events-table">
        <thead>
          <tr>
            <th scope="col">Timestamp</th>
            <th scope="col">Type</th>
            <th scope="col">Severity</th>
            <th scope="col">Principal</th>
            <th scope="col">Resource</th>
            <th scope="col">Decision</th>
            <th scope="col">Reason / Policy</th>
            <th scope="col">Risk</th>
            <th scope="col">IP</th>
            <th scope="col">Request ID</th>
          </tr>
        </thead>
        <tbody>
          {events.map((e, i) => {
            const sev = eventSeverity(e);
            return (
              <tr key={e.requestId + i}>
                <td className="nowrap tabular muted">{fmtTime(e.timestamp)}</td>
                <td className="nowrap">{e.eventType.replace("_", " ")}</td>
                <td><Pill kind={sev.kind}>{sev.label}</Pill></td>
                <td className="id-cell" title={e.roles?.length ? `roles: ${e.roles.join(", ")}` : undefined}>
                  {e.principalId ?? "—"}
                  {e.roles?.length ? <span className="sub-line">{e.roles.join(", ")}</span> : null}
                </td>
                <td className="mono wrap-cell">{e.resource ? `${e.resource}:${e.action}` : "—"}</td>
                <td>
                  {e.decision ? <Pill kind={e.decision}>{e.decision}</Pill> : "—"}
                  {showCache && e.eventType === "decision" && (
                    <span className="sub-line">{e.cached ? "hit" : "miss"}</span>
                  )}
                </td>
                <td className="wrap-cell">
                  <span style={{ fontWeight: 600 }}>{e.reasonCode ?? "—"}</span>
                  {e.policyId ? <span className="sub-line">Policy: {e.policyId}</span> : null}
                  {e.detail ? <span className="sub-line">{e.detail}</span> : null}
                </td>
                <td className="wrap-cell">
                  {e.riskLevel ? (
                    <Pill kind={e.riskLevel}>{e.riskScore != null ? `${e.riskLevel} (${e.riskScore})` : e.riskLevel}</Pill>
                  ) : "—"}
                  {e.riskReasons?.length && e.riskLevel && e.riskLevel !== "low" ? (
                    <span className="sub-line">{e.riskReasons.join("; ")}</span>
                  ) : null}
                </td>
                <td className="nowrap tabular muted">{e.sourceIp ?? "—"}</td>
                <td className="id-cell" style={{ minWidth: 140 }}>{e.requestId}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function AuditView({ title, subtitle, base, riskFloor, headerExtra, showCache = true }: {
  title: string; subtitle: string; base: AuditQuery; riskFloor?: boolean; headerExtra?: ReactNode; showCache?: boolean;
}) {
  const [f, setF] = useState({ decision: "", principalId: "", resource: "", riskLevel: "", q: "", eventType: "" });
  const [applied, setApplied] = useState(f);
  const [page, setPage] = useState(1);
  const size = 25;
  const res = useAsync<AuditPage>(() => {
    const query: AuditQuery = { ...base, page, pageSize: size };
    for (const [k, v] of Object.entries(applied)) if (v) (query as any)[k] = v;
    if (riskFloor && !applied.riskLevel) query.minRiskLevel = "medium";
    return api.audit(query);
  }, [applied, page, JSON.stringify(base), riskFloor]);

  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => setF({ ...f, [k]: e.target.value });
  const apply = (e: React.FormEvent) => { e.preventDefault(); setPage(1); setApplied(f); };
  const reset = () => {
    const blank = { decision: "", principalId: "", resource: "", riskLevel: "", q: "", eventType: "" };
    setF(blank); setApplied(blank); setPage(1);
  };

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">{title}</h1>
          <p className="page-subtitle">{subtitle}</p>
        </div>
        <div className="page-header-actions">
          {res.updatedAt && <span className="updated-note tabular">Updated {fmtShortTime(res.updatedAt)}</span>}
          <button type="button" className="btn" onClick={res.reload}><IconRefresh size={14} /> Refresh</button>
        </div>
      </div>

      {headerExtra}

      <form className="toolbar" onSubmit={apply}>
        <input placeholder="Search..." value={f.q} onChange={set("q")} aria-label="Search" />
        <input placeholder="Principal" value={f.principalId} onChange={set("principalId")} aria-label="Principal" />
        <input placeholder="Resource" value={f.resource} onChange={set("resource")} aria-label="Resource" />
        {!base.eventType && (
          <select value={f.eventType} onChange={set("eventType")} aria-label="Event type">
            <option value="">All events</option>
            <option value="decision">Decisions</option>
            <option value="auth_failure">Auth failures</option>
            <option value="policy_change">Policy changes</option>
            <option value="security">Security events</option>
          </select>
        )}
        {!base.decision && (
          <select value={f.decision} onChange={set("decision")} aria-label="Decision">
            <option value="">Any decision</option>
            <option value="ALLOW">ALLOW</option>
            <option value="DENY">DENY</option>
          </select>
        )}
        {!riskFloor ? (
          <select value={f.riskLevel} onChange={set("riskLevel")} aria-label="Risk level">
            <option value="">Any risk</option>
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>
        ) : (
          <select value={f.riskLevel} onChange={set("riskLevel")} aria-label="Risk level">
            <option value="">Medium and above</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>
        )}
        <button type="submit" className="btn primary">Apply</button>
        <button type="button" className="btn" onClick={reset}>Reset</button>
      </form>

      <div className="panel">
        <Boundary a={res} empty={(p) => p.items.length === 0 && "No events match these filters."}>
          {(p) => {
            const pages = Math.max(1, Math.ceil(p.total / size));
            return (
              <>
                <EventTable events={p.items} showCache={showCache} />
                <div className="table-footer">
                  <span className="tabular">{p.total} event{p.total === 1 ? "" : "s"} · page {p.page} of {pages}</span>
                  <div className="row">
                    <button type="button" className="btn sm" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</button>
                    <button type="button" className="btn sm" disabled={page >= pages} onClick={() => setPage(page + 1)}>Next</button>
                  </div>
                </div>
              </>
            );
          }}
        </Boundary>
      </div>
    </>
  );
}

function Risk() {
  const stats = useAsync(() => api.stats(60), []);
  return (
    <AuditView
      title="Risk Monitoring"
      subtitle="Access decisions assessed at medium risk or higher."
      base={{ eventType: "decision" }}
      riskFloor
      headerExtra={
        <div className="panel">
          <div className="panel-body row" style={{ justifyContent: "space-between" }}>
            <Boundary a={stats}>
              {(s) => (
                <>
                  <div className="row">
                    <Pill kind="low">LOW {s.byRiskLevel.low}</Pill>
                    <Pill kind="medium">MEDIUM {s.byRiskLevel.medium}</Pill>
                    <Pill kind="high">HIGH {s.byRiskLevel.high}</Pill>
                    <Pill kind="critical">CRITICAL {s.byRiskLevel.critical}</Pill>
                  </div>
                  <span className="muted" style={{ fontSize: 12 }}>Rule-based scoring (request rate, denials, probing, auth failures) — last 60 minutes.</span>
                </>
              )}
            </Boundary>
          </div>
        </div>
      }
    />
  );
}

const SECURITY_TABS = [
  { id: "all", label: "All", codes: undefined },
  { id: "logins", label: "Logins", codes: ["LOGIN_SUCCEEDED", "LOGIN_FAILED", "DEVICE_OTP_REQUESTED", "DEVICE_OTP_RESENT", "DEVICE_OTP_VERIFIED", "DEVICE_OTP_FAILED", "DEVICE_OTP_EXPIRED", "DEVICE_OTP_RATE_LIMITED"] },
  { id: "devices", label: "Suspicious devices", codes: ["DEVICE_SUSPICIOUS", "DEVICE_APPROVAL_FAILED", "DEVICE_OTP_FAILED", "DEVICE_OTP_RATE_LIMITED"] },
  { id: "stepup", label: "Step-up & grants", codes: ["STEP_UP_CHALLENGE_ISSUED", "STEP_UP_VERIFIED", "STEP_UP_FAILED", "STEP_UP_GRANT_ISSUED", "STEP_UP_GRANT_CONSUMED", "STEP_UP_GRANT_REJECTED"] },
  { id: "attacks", label: "Attacks", codes: ["BRUTE_FORCE_LOCKOUT", "CREDENTIAL_STUFFING", "DISTRIBUTED_GUESSING", "CSRF_REJECTED", "XSS_DETECTED"] }
] as const;

function SecurityEventsView() {
  const [tab, setTab] = useState<(typeof SECURITY_TABS)[number]["id"]>("all");
  const active = SECURITY_TABS.find((t) => t.id === tab) ?? SECURITY_TABS[0];
  const base: AuditQuery = active.codes ? { eventType: "security", reasonCodes: [...active.codes] } : { eventType: "security" };
  return (
    <AuditView
      title="Security Events"
      subtitle="Authentication, brute-force, device trust, step-up grant, session, and MFA telemetry."
      base={base}
      showCache={false}
      headerExtra={
        <div className="tabs" role="group" aria-label="Security event categories">
          {SECURITY_TABS.map((t) => (
            <button key={t.id} type="button" className="tab" aria-pressed={tab === t.id} onClick={() => setTab(t.id)}>{t.label}</button>
          ))}
        </div>
      }
    />
  );
}

// ------------------------------------------------------------------ policies
const TEMPLATE = JSON.stringify({
  id: "new-policy",
  name: "Describe the policy",
  enabled: true,
  effect: "ALLOW",
  resource: "orders",
  actions: ["read"],
  conditions: { roles: ["customer"] }
}, null, 2);

function PolicyEditor({ initial, creating, onClose, onSaved }: { initial: string; creating: boolean; onClose: () => void; onSaved: () => void }) {
  const [text, setText] = useState(initial);
  const [msg, setMsg] = useState<{ kind: "ok" | "bad"; lines: string[] }>();
  const [busy, setBusy] = useState(false);

  const parse = () => {
    try { return JSON.parse(text); }
    catch (e) { setMsg({ kind: "bad", lines: ["Invalid JSON: " + (e as Error).message] }); return undefined; }
  };

  const check = async () => {
    const p = parse();
    if (p === undefined) return;
    try {
      const r = await api.validate(p);
      setMsg(r.valid ? { kind: "ok", lines: ["Policy is valid."] } : { kind: "bad", lines: r.errors });
    } catch (e) { setMsg({ kind: "bad", lines: [(e as Error).message] }); }
  };

  const save = async () => {
    const p = parse();
    if (p === undefined) return;
    setBusy(true);
    try {
      await (creating ? api.create(p) : api.update(p.id, p));
      onSaved();
    } catch (e) {
      const ex = e as ApiError;
      setMsg({
        kind: "bad",
        lines: ex.details?.length
          ? ex.details
          : [ex.status === 403 ? "Your key is read-only (auditor); policy changes need an admin key." : ex.message]
      });
    } finally { setBusy(false); }
  };

  return (
    <div className="panel">
      <div className="panel-header">
        <h2 className="panel-title">{creating ? "New policy" : "Edit policy"}</h2>
      </div>
      <div className="panel-body">
        <textarea className="policy-editor" value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} aria-label="Policy JSON" />
        {msg && <div className={`banner ${msg.kind}`} role="status" style={{ marginTop: 10 }}>{msg.lines.map((l, i) => <div key={i}>{l}</div>)}</div>}
        <div className="row" style={{ marginTop: 12 }}>
          <button type="button" className="btn" onClick={check}>Validate</button>
          <span className="spacer" />
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button type="button" className="btn primary" disabled={busy} onClick={save}>{busy ? "Saving..." : "Save"}</button>
        </div>
      </div>
    </div>
  );
}

function Policies() {
  const list = useAsync(() => api.policies(), []);
  const [editing, setEditing] = useState<{ text: string; creating: boolean }>();
  const { act, banner } = useAction(list.reload);

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Policies</h1>
          <p className="page-subtitle">Explicit DENY always overrides ALLOW. Unmatched requests default-deny and policy edits invalidate cache immediately.</p>
        </div>
        <div className="page-header-actions">
          {!editing && (
            <>
              <button type="button" className="btn primary" onClick={() => setEditing({ text: TEMPLATE, creating: true })}>New policy</button>
              <button type="button" className="btn" onClick={list.reload}><IconRefresh size={14} /> Refresh</button>
            </>
          )}
        </div>
      </div>

      {banner}

      {editing && (
        <PolicyEditor
          key={editing.text}
          initial={editing.text}
          creating={editing.creating}
          onClose={() => setEditing(undefined)}
          onSaved={() => { setEditing(undefined); list.reload(); }}
        />
      )}

      <div className="panel">
        <Boundary a={list} empty={(d) => d.policies.length === 0 && "No policies loaded. Every request is currently denied."}>
          {(d) => (
            <>
              <div className="panel-header">
                <h2 className="panel-title">Active policy set</h2>
                <span className="panel-meta tabular">Version {d.policyVersion} · {d.policies.length} policies</span>
              </div>
              <div className="tablewrap" tabIndex={0} role="region" aria-label="Policies table">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">ID</th>
                      <th scope="col">Name</th>
                      <th scope="col">Effect</th>
                      <th scope="col">Resource</th>
                      <th scope="col">Actions</th>
                      <th scope="col">Conditions</th>
                      <th scope="col" className="num">Priority</th>
                      <th scope="col">Status</th>
                      <th scope="col">Manage</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.policies.map((p: Policy) => (
                      <tr key={p.id}>
                        <td className="nowrap mono" style={{ fontWeight: 600 }}>{p.id}</td>
                        <td>{p.name}{p.requireStepUp && <span className="sub-line">Requires step-up grant</span>}</td>
                        <td><Pill kind={p.effect}>{p.effect}</Pill></td>
                        <td className="nowrap mono">{p.resource}</td>
                        <td className="wrap-cell mono">{p.actions.join(", ")}</td>
                        <td className="wrap-cell muted" style={{ fontSize: 12 }}>{p.conditions ? JSON.stringify(p.conditions) : "—"}</td>
                        <td className="num">{p.priority ?? 0}</td>
                        <td><Pill kind={p.enabled ? "up" : "disabled"}>{p.enabled ? "enabled" : "disabled"}</Pill></td>
                        <td>
                          <div className="actions">
                            <button type="button" className="btn sm" onClick={() => act(() => api.setEnabled(p.id, !p.enabled))}>
                              {p.enabled ? "Disable" : "Enable"}
                            </button>
                            <button type="button" className="btn sm" onClick={() => setEditing({ text: JSON.stringify(p, null, 2), creating: false })}>
                              Edit
                            </button>
                            <button
                              type="button"
                              className="btn sm danger"
                              onClick={() => { if (confirm(`Delete policy "${p.id}"?`)) void act(() => api.remove(p.id)); }}
                            >
                              Delete
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </Boundary>
      </div>
    </>
  );
}

// ------------------------------------------------------------------ users & identity (with native <dialog> drawer)
function UserDetailDrawer({ userId, onClose, onMutated }: { userId?: string; onClose: () => void; onMutated: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const detail = useAsync<ObservedUserDetail | null>(() => (userId ? api.user(userId) : Promise.resolve(null)), [userId]);
  const events = useAsync<AuditPage | null>(() => (userId ? api.audit({ principalId: userId, eventType: "security", page: 1, pageSize: 10 }) : Promise.resolve(null)), [userId]);
  const { act, banner } = useAction(() => {
    detail.reload();
    events.reload();
    onMutated();
  });

  useEffect(() => {
    const dlg = ref.current;
    if (!dlg) return;
    if (userId) {
      if (!dlg.open) dlg.show();
    } else if (dlg.open) {
      dlg.close();
    }
  }, [userId]);

  useEffect(() => {
    if (!userId) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [userId, onClose]);

  return (
    <dialog ref={ref} className="drawer" aria-labelledby={titleId}>
      {userId && (
        <>
          <div className="drawer-header">
            <div style={{ minWidth: 0 }}>
              <h2 id={titleId} className="drawer-title">Identity detail: {userId}</h2>
              <p className="drawer-sub">Observed identity aggregated from live sessions, devices, and audit telemetry</p>
            </div>
            <button type="button" className="btn sm" onClick={onClose} aria-label="Close identity detail">
              <IconClose size={14} /> Close
            </button>
          </div>
          <div className="drawer-body">
            {banner}
            <Boundary a={detail}>
              {(d) => d && (
                <>
                  <dl className="drawer-kv">
                    <div className="drawer-kv-item">
                      <dt>Verified roles</dt>
                      <dd>{d.user.roles.length ? d.user.roles.join(", ") : "None observed"}</dd>
                    </div>
                    <div className="drawer-kv-item">
                      <dt>Auth state</dt>
                      <dd><Pill kind={d.user.activeSessionCount > 0 ? "active" : "neutral"}>{d.user.activeSessionCount > 0 ? "ACTIVE" : "NO SESSION"}</Pill></dd>
                    </div>
                    <div className="drawer-kv-item">
                      <dt>MFA state</dt>
                      <dd><Pill kind={d.user.mfaEnrolled ? "ok" : "neutral"}>{d.user.mfaEnrolled ? "ENROLLED" : "NOT ENROLLED"}</Pill></dd>
                    </div>
                    <div className="drawer-kv-item">
                      <dt>Last login</dt>
                      <dd className="tabular" style={{ fontSize: 12 }}>{d.user.lastLoginAt ? fmtTime(d.user.lastLoginAt) : "—"}</dd>
                    </div>
                    <div className="drawer-kv-item">
                      <dt>Last seen</dt>
                      <dd className="tabular" style={{ fontSize: 12 }}>{d.user.lastSeenAt ? fmtTime(d.user.lastSeenAt) : "—"}</dd>
                    </div>
                    <div className="drawer-kv-item">
                      <dt>Last IP</dt>
                      <dd className="tabular">{d.user.lastIp ?? "—"}</dd>
                    </div>
                  </dl>

                  <div className="row">
                    <button
                      type="button"
                      className="btn danger"
                      onClick={() => { if (confirm(`Revoke all sessions for "${userId}"?`)) void act(() => api.userSecurityAction(userId, "revoke-sessions")); }}
                    >
                      Revoke all sessions
                    </button>
                    <button
                      type="button"
                      className="btn danger"
                      onClick={() => { if (confirm(`Reset MFA and revoke all sessions for "${userId}"?`)) void act(() => api.userSecurityAction(userId, "reset-mfa")); }}
                    >
                      Reset MFA
                    </button>
                  </div>

                  <div className="drawer-section">
                    <h3>Devices ({d.devices.length})</h3>
                    {d.devices.length === 0 ? (
                      <p className="muted">No registered devices.</p>
                    ) : (
                      <div className="panel" style={{ marginBottom: 0 }}>
                        <div className="tablewrap">
                          <table>
                            <thead>
                              <tr><th scope="col">Name</th><th scope="col">OS / Browser</th><th scope="col">Status</th><th scope="col">Risk</th><th scope="col">Last seen</th></tr>
                            </thead>
                            <tbody>
                              {d.devices.map((dev) => (
                                <tr key={dev.deviceId}>
                                  <td>{dev.name}<span className="sub-line">{shortId(dev.deviceId, 14)}</span></td>
                                  <td>{[dev.os, dev.browser].filter(Boolean).join(" / ") || "—"}</td>
                                  <td><Pill kind={dev.status}>{dev.status}</Pill></td>
                                  <td><Pill kind={dev.suspicious ? "high" : (dev.riskScore ?? 0) >= 30 ? "medium" : "low"}>{dev.riskScore ?? 0}</Pill></td>
                                  <td className="nowrap tabular muted">{dev.lastSeenAt ? fmtShortTime(dev.lastSeenAt) : "—"}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    )}
                  </div>

                  <div className="drawer-section">
                    <h3>Sessions ({d.sessions.length})</h3>
                    {d.sessions.length === 0 ? (
                      <p className="muted">No recorded sessions.</p>
                    ) : (
                      <div className="panel" style={{ marginBottom: 0 }}>
                        <div className="tablewrap">
                          <table>
                            <thead>
                              <tr><th scope="col">Session</th><th scope="col">Status</th><th scope="col">Device</th><th scope="col">MFA</th><th scope="col">Last seen</th></tr>
                            </thead>
                            <tbody>
                              {d.sessions.map((s) => (
                                <tr key={s.sessionId}>
                                  <td className="id-cell" title={s.sessionId}>{shortId(s.sessionId, 14)}</td>
                                  <td><Pill kind={s.revoked ? "revoked" : "active"}>{s.revoked ? s.revokedReason || "revoked" : "active"}</Pill></td>
                                  <td>{s.deviceName ? `${s.deviceName} (${s.deviceStatus ?? "unknown"})` : (s.deviceId ? shortId(s.deviceId, 12) : "—")}</td>
                                  <td className="nowrap tabular muted">{s.mfaAt ? fmtShortTime(s.mfaAt) : "—"}</td>
                                  <td className="nowrap tabular muted">{fmtShortTime(s.lastSeenAt)}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    )}
                  </div>

                  <div className="drawer-section">
                    <h3>Recent security events</h3>
                    <Boundary a={events} empty={(p) => (!p || p.items.length === 0) ? "No recent security events for this identity." : false}>
                      {(p) => p && (
                        <div className="panel" style={{ marginBottom: 0 }}>
                          <div className="tablewrap">
                            <table>
                              <thead>
                                <tr><th scope="col">Time</th><th scope="col">Severity</th><th scope="col">Event</th></tr>
                              </thead>
                              <tbody>
                                {p.items.map((ev, i) => {
                                  const sev = eventSeverity(ev);
                                  return (
                                    <tr key={ev.requestId + i}>
                                      <td className="nowrap tabular muted">{fmtTime(ev.timestamp)}</td>
                                      <td><Pill kind={sev.kind}>{sev.label}</Pill></td>
                                      <td className="wrap-cell">{ev.reasonCode ?? "—"}{ev.detail ? <span className="sub-line">{ev.detail}</span> : null}</td>
                                    </tr>
                                  );
                                })}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      )}
                    </Boundary>
                  </div>
                </>
              )}
            </Boundary>
          </div>
        </>
      )}
    </dialog>
  );
}

function Users() {
  const [search, setSearch] = useState("");
  const [applied, setApplied] = useState("");
  const [selected, setSelected] = useState<string>();
  const list = useAsync(() => api.users({ q: applied || undefined, page: 1, pageSize: 100 }), [applied]);

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Users &amp; Identity</h1>
          <p className="page-subtitle">Verified identities observed in active sessions, devices, and audit telemetry. No passwords or credentials are stored.</p>
        </div>
        <div className="page-header-actions">
          <button type="button" className="btn" onClick={list.reload}><IconRefresh size={14} /> Refresh</button>
        </div>
      </div>

      <form className="toolbar" onSubmit={(e) => { e.preventDefault(); setApplied(search.trim()); }}>
        <input placeholder="Filter by user ID or role..." value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Filter users" style={{ minWidth: 240 }} />
        <button type="submit" className="btn primary">Apply</button>
        <button type="button" className="btn" onClick={() => { setSearch(""); setApplied(""); }}>Reset</button>
      </form>

      <div className="panel">
        <Boundary a={list} empty={(d) => d.items.length === 0 && "No observed users match this filter."}>
          {(d) => (
            <>
              <div className="tablewrap" tabIndex={0} role="region" aria-label="Observed users directory">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">User ID</th>
                      <th scope="col">Roles</th>
                      <th scope="col">Auth state</th>
                      <th scope="col">MFA</th>
                      <th scope="col" className="num">Sessions</th>
                      <th scope="col" className="num">Devices</th>
                      <th scope="col">Last login</th>
                      <th scope="col">Last seen</th>
                      <th scope="col">Last IP</th>
                      <th scope="col">Detail</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.items.map((u) => (
                      <tr key={u.userId}>
                        <td className="id-cell" style={{ fontWeight: 600 }}>{u.userId}</td>
                        <td>{u.roles.length ? u.roles.join(", ") : <span className="muted">None observed</span>}</td>
                        <td><Pill kind={u.activeSessionCount > 0 ? "active" : "neutral"}>{u.activeSessionCount > 0 ? "ACTIVE" : "NO SESSION"}</Pill></td>
                        <td><Pill kind={u.mfaEnrolled ? "ok" : "neutral"}>{u.mfaEnrolled ? "ENROLLED" : "NONE"}</Pill></td>
                        <td className="num">{u.activeSessionCount} / {u.sessionCount}</td>
                        <td className="num">
                          {u.deviceCount}
                          <span className="sub-line">{u.trustedDeviceCount}T · {u.pendingDeviceCount}P · {u.revokedDeviceCount}R</span>
                        </td>
                        <td className="nowrap tabular muted">{u.lastLoginAt ? fmtTime(u.lastLoginAt) : "—"}</td>
                        <td className="nowrap tabular muted">{u.lastSeenAt ? fmtTime(u.lastSeenAt) : "—"}</td>
                        <td className="nowrap tabular muted">{u.lastIp ?? "—"}</td>
                        <td>
                          <button type="button" className="btn sm" onClick={() => setSelected(u.userId)}>Inspect</button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="table-footer">
                <span className="tabular">{d.total} observed identit{d.total === 1 ? "y" : "ies"}</span>
                <span>T = trusted · P = pending · R = revoked</span>
              </div>
            </>
          )}
        </Boundary>
      </div>

      <UserDetailDrawer userId={selected} onClose={() => setSelected(undefined)} onMutated={list.reload} />
    </>
  );
}

// ------------------------------------------------------------------ devices
function Devices() {
  const [status, setStatus] = useState("");
  const [suspicious, setSuspicious] = useState("");
  const [q, setQ] = useState("");
  const [applied, setApplied] = useState({ status: "", suspicious: "", q: "" });
  const list = useAsync(() => api.devices({
    status: applied.status || undefined,
    suspicious: applied.suspicious || undefined,
    q: applied.q || undefined,
    page: 1,
    pageSize: 100
  }), [applied]);
  const { act, banner } = useAction(list.reload);

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Devices</h1>
          <p className="page-subtitle">Registered client devices, trust states, and server-computed risk. Revocation takes effect on the next request.</p>
        </div>
        <div className="page-header-actions">
          <button type="button" className="btn" onClick={list.reload}><IconRefresh size={14} /> Refresh</button>
        </div>
      </div>

      {banner}

      <form className="toolbar" onSubmit={(e) => { e.preventDefault(); setApplied({ status, suspicious, q: q.trim() }); }}>
        <input placeholder="Search device, user, OS, IP..." value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search devices" style={{ minWidth: 220 }} />
        <select aria-label="Device trust status" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">All statuses</option>
          <option value="trusted">Trusted</option>
          <option value="pending">Pending</option>
          <option value="revoked">Revoked</option>
        </select>
        <select aria-label="Device risk filter" value={suspicious} onChange={(e) => setSuspicious(e.target.value)}>
          <option value="">All risk levels</option>
          <option value="true">Suspicious only</option>
          <option value="false">Normal only</option>
        </select>
        <button type="submit" className="btn primary">Apply</button>
        <button type="button" className="btn" onClick={() => { setStatus(""); setSuspicious(""); setQ(""); setApplied({ status: "", suspicious: "", q: "" }); }}>Reset</button>
      </form>

      <div className="panel">
        <Boundary a={list} empty={(d) => d.devices.length === 0 && "No devices are registered."}>
          {(d) => (
            <>
              <div className="tablewrap" tabIndex={0} role="region" aria-label="Registered devices table">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Device name</th>
                      <th scope="col">User</th>
                      <th scope="col">OS</th>
                      <th scope="col">Browser</th>
                      <th scope="col">Status</th>
                      <th scope="col">Risk</th>
                      <th scope="col">Last seen</th>
                      <th scope="col">Last IP</th>
                      <th scope="col">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.devices.map((x) => (
                      <tr key={x.deviceId}>
                        <td>
                          <strong style={{ fontWeight: 600 }}>{x.name}</strong>
                          <span className="sub-line" title={x.deviceId}>{shortId(x.deviceId, 16)}</span>
                        </td>
                        <td className="id-cell">{x.userId}</td>
                        <td className="nowrap" title={x.userAgent || undefined}>{x.os ?? "—"}</td>
                        <td className="nowrap" title={x.userAgent || undefined}>{x.browser ?? "—"}</td>
                        <td><Pill kind={x.status}>{x.status}</Pill></td>
                        <td>
                          <Pill kind={x.suspicious ? "high" : (x.riskScore ?? 0) >= 30 ? "medium" : "low"}>
                            {x.riskScore ?? 0}{x.anomalyCount ? ` (${x.anomalyCount})` : ""}
                          </Pill>
                        </td>
                        <td className="nowrap tabular muted">
                          {x.lastSeenAt ? fmtTime(x.lastSeenAt) : "—"}
                          {x.lastLoginAt && <span className="sub-line">Login {fmtShortTime(x.lastLoginAt)}</span>}
                        </td>
                        <td className="nowrap tabular muted">
                          {x.lastIp ?? "—"}
                          {x.lastLocation && <span className="sub-line">{x.lastLocation}</span>}
                        </td>
                        <td>
                          <div className="actions">
                            {x.status === "pending" && (
                              <button type="button" className="btn sm" onClick={() => act(() => api.securityAction("devices", x.deviceId, "approve"))}>Approve</button>
                            )}
                            {x.status !== "revoked" && (
                              <button
                                type="button"
                                className="btn sm danger"
                                onClick={() => { if (confirm(`Revoke device "${x.name}"?`)) void act(() => api.securityAction("devices", x.deviceId, "revoke")); }}
                              >
                                Revoke
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="table-footer">
                <span className="tabular">{d.total} device{d.total === 1 ? "" : "s"}</span>
                <span>Hover OS/Browser for raw User-Agent</span>
              </div>
            </>
          )}
        </Boundary>
      </div>
    </>
  );
}

// ------------------------------------------------------------------ sessions
function Sessions() {
  const [revoked, setRevoked] = useState("");
  const [q, setQ] = useState("");
  const [applied, setApplied] = useState({ revoked: "", q: "" });
  const list = useAsync(() => api.sessions({
    revoked: applied.revoked || undefined,
    q: applied.q || undefined,
    page: 1,
    pageSize: 100
  }), [applied]);
  const { act, banner } = useAction(list.reload);
  const [targetUser, setTargetUser] = useState("");
  const knownUsers = [...new Set((list.data?.sessions ?? []).map((s) => s.userId))].sort();
  const chosenUser = targetUser && knownUsers.includes(targetUser) ? targetUser : (knownUsers[0] ?? "");

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Sessions</h1>
          <p className="page-subtitle">Active and revoked server-side sessions with verified device linkage and expiration deadlines.</p>
        </div>
        <div className="page-header-actions">
          <button type="button" className="btn" onClick={list.reload}><IconRefresh size={14} /> Refresh</button>
        </div>
      </div>

      {banner}

      <form className="toolbar" onSubmit={(e) => { e.preventDefault(); setApplied({ revoked, q: q.trim() }); }}>
        <input placeholder="Search session, user, device, IP..." value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search sessions" style={{ minWidth: 230 }} />
        <select aria-label="Session state" value={revoked} onChange={(e) => setRevoked(e.target.value)}>
          <option value="">All states</option>
          <option value="false">Active only</option>
          <option value="true">Revoked / expired</option>
        </select>
        <button type="submit" className="btn primary">Apply</button>
        <button type="button" className="btn" onClick={() => { setRevoked(""); setQ(""); setApplied({ revoked: "", q: "" }); }}>Reset</button>
      </form>

      <div className="panel">
        <Boundary a={list} empty={(d) => d.sessions.length === 0 && "No sessions recorded."}>
          {(d) => (
            <>
              <div className="tablewrap" tabIndex={0} role="region" aria-label="Sessions table">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">User</th>
                      <th scope="col">Session ID</th>
                      <th scope="col">Device</th>
                      <th scope="col">IP address</th>
                      <th scope="col">Created</th>
                      <th scope="col">Last activity</th>
                      <th scope="col">Expiry</th>
                      <th scope="col">Status</th>
                      <th scope="col">Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.sessions.map((s) => (
                      <tr key={s.sessionId}>
                        <td className="id-cell">{s.userId}</td>
                        <td className="id-cell" title={s.sessionId}>{shortId(s.sessionId, 14)}</td>
                        <td title={s.deviceId ?? undefined}>
                          {s.deviceName ? (
                            <>
                              {s.deviceName}
                              {s.deviceStatus && <span className="sub-line"><Pill kind={s.deviceStatus}>{s.deviceStatus}</Pill></span>}
                            </>
                          ) : (s.deviceId ? shortId(s.deviceId, 12) : "—")}
                        </td>
                        <td className="nowrap tabular muted">{s.ip ?? "—"}</td>
                        <td className="nowrap tabular muted">{fmtTime(s.createdAt)}</td>
                        <td className="nowrap tabular muted">
                          {fmtTime(s.lastSeenAt)}
                          {s.mfaAt && <span className="sub-line">MFA: {fmtShortTime(s.mfaAt)}</span>}
                        </td>
                        <td className="nowrap tabular muted">
                          {fmtTime(s.expiresAt)}
                          {s.idleExpiresAt && <span className="sub-line">Idle: {fmtShortTime(s.idleExpiresAt)}</span>}
                        </td>
                        <td>
                          <Pill kind={s.revoked ? "revoked" : "active"}>{s.revoked ? (s.revokedReason || "revoked") : "active"}</Pill>
                        </td>
                        <td>
                          {!s.revoked ? (
                            <button
                              type="button"
                              className="btn sm danger"
                              onClick={() => { if (confirm("Revoke this session?")) void act(() => api.securityAction("sessions", s.sessionId, "revoke")); }}
                            >
                              Revoke
                            </button>
                          ) : <span className="muted">—</span>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="table-footer">
                <span className="tabular">{d.total} session{d.total === 1 ? "" : "s"}</span>
                <span>Revocation applies immediately to the next request</span>
              </div>
            </>
          )}
        </Boundary>
      </div>

      {knownUsers.length > 0 && (
        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title">User-level security actions</h2>
            <span className="panel-meta">Admin key required</span>
          </div>
          <div className="panel-body">
            <div className="toolbar" style={{ marginBottom: 0 }}>
              <select aria-label="Target user" value={chosenUser} onChange={(e) => setTargetUser(e.target.value)}>
                {knownUsers.map((u) => <option key={u} value={u}>{u}</option>)}
              </select>
              <button
                type="button"
                className="btn danger"
                onClick={() => { if (confirm(`Revoke all sessions for "${chosenUser}"?`)) void act(() => api.userSecurityAction(chosenUser, "revoke-sessions")); }}
              >
                Revoke all sessions
              </button>
              <button
                type="button"
                className="btn danger"
                onClick={() => { if (confirm(`Reset MFA and revoke all sessions for "${chosenUser}"?`)) void act(() => api.userSecurityAction(chosenUser, "reset-mfa")); }}
              >
                Reset MFA
              </button>
            </div>
          </div>
        </section>
      )}
    </>
  );
}

// ------------------------------------------------------------------ service health & configuration
function Health() {
  const status = useAsync<PdsStatus>(() => api.status(), []);
  const ready = useAsync<Readiness>(() => api.readiness(), []);
  const sec = useAsync<SecurityStatus>(() => api.securityStatus(), []);
  const reload = () => { status.reload(); ready.reload(); sec.reload(); };

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Service Health</h1>
          <p className="page-subtitle">Live readiness and datastore connectivity probes from the Policy Decision Service.</p>
        </div>
        <div className="page-header-actions">
          <button type="button" className="btn" onClick={reload}><IconRefresh size={14} /> Refresh</button>
        </div>
      </div>

      <section className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Readiness probe</h2>
          <span className="panel-meta">GET /readyz</span>
        </div>
        <Boundary a={ready}>
          {(r) => (
            <dl className="kv-grid">
              <dt>Overall status</dt>
              <dd><Pill kind={r.httpStatus === 200 ? "up" : "down"}>{r.status}</Pill> <span className="muted" style={{ marginLeft: 8 }}>HTTP {r.httpStatus}</span></dd>
              {Object.entries(r.checks).map(([k, v]) => (
                <Fragment key={k}>
                  <dt style={{ textTransform: "capitalize" }}>{k}</dt>
                  <dd><Pill kind={v === "up" || v === "loaded" ? "up" : "down"}>{v}</Pill></dd>
                </Fragment>
              ))}
            </dl>
          )}
        </Boundary>
      </section>

      <section className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Policy service runtime</h2>
        </div>
        <Boundary a={status}>
          {(s) => (
            <dl className="kv-grid">
              <dt>Service &amp; version</dt><dd>{s.service} {s.version}</dd>
              <dt>Uptime</dt><dd className="tabular">{fmtUptime(s.uptimeSeconds)}</dd>
              <dt>Audit store</dt>
              <dd>
                {s.audit.store} <Pill kind={s.audit.status === "up" ? "up" : "down"}>{s.audit.status}</Pill>
                {s.audit.buffered > 0 && <span className="muted" style={{ marginLeft: 8 }}>({s.audit.buffered} events buffered)</span>}
              </dd>
              <dt>Decision cache</dt>
              <dd>{s.cache.enabled ? <Pill kind={s.cache.status === "up" ? "up" : "down"}>{s.cache.status}</Pill> : <Pill kind="neutral">disabled</Pill>}</dd>
            </dl>
          )}
        </Boundary>
      </section>

      <section className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Continuous verification</h2>
        </div>
        <Boundary a={sec}>
          {(s) => (
            <dl className="kv-grid">
              <dt>Security store</dt><dd>{s.store} <Pill kind={s.storeUp ? "up" : "down"}>{s.storeUp ? "up" : "down"}</Pill></dd>
              <dt>MFA encryption key</dt><dd><Pill kind={s.mfaConfigured ? "ok" : "disabled"}>{s.mfaConfigured ? "configured" : "disabled"}</Pill></dd>
            </dl>
          )}
        </Boundary>
      </section>
    </>
  );
}

function Config() {
  const status = useAsync<PdsStatus>(() => api.status(), []);
  const sec = useAsync<SecurityStatus>(() => api.securityStatus(), []);
  const reload = () => { status.reload(); sec.reload(); };

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Configuration</h1>
          <p className="page-subtitle">Read-only runtime settings loaded from environment variables. Secrets and key material are never exposed.</p>
        </div>
        <div className="page-header-actions">
          <button type="button" className="btn" onClick={reload}><IconRefresh size={14} /> Refresh</button>
        </div>
      </div>

      <section className="panel">
        <div className="panel-header"><h2 className="panel-title">Policy &amp; audit settings</h2></div>
        <Boundary a={status}>
          {(s) => (
            <dl className="kv-grid">
              <dt>Policy set version</dt><dd className="tabular">{s.policyVersion}</dd>
              <dt>Policies (enabled / total)</dt>
              <dd className="tabular">{s.enabledPolicyCount} / {s.policyCount}{s.policyCount === 0 && " — default deny for all requests"}</dd>
              <dt>Audit mode</dt>
              <dd>
                <Pill kind={s.audit.mode === "required" ? "ok" : "warn"}>{s.audit.mode}</Pill>{" "}
                <span className="muted">
                  {s.audit.mode === "required"
                    ? "Decisions fail closed when audit persistence is unavailable."
                    : "Decisions continue during audit outages; events are buffered."}
                </span>
              </dd>
              <dt>Audit store</dt>
              <dd>
                {s.audit.store}
                {s.audit.store === "memory" && <span className="status-text-warn" style={{ marginLeft: 8 }}>NOT durable; set MONGODB_URI</span>}
              </dd>
              <dt>Decision cache TTL</dt>
              <dd>{s.cache.enabled ? `${s.cache.ttlSeconds}s` : <Pill kind="neutral">disabled</Pill>}</dd>
              <dt>Admin keys configured</dt><dd className="tabular">{s.adminKeys}</dd>
            </dl>
          )}
        </Boundary>
      </section>

      <section className="panel">
        <div className="panel-header"><h2 className="panel-title">Security &amp; session limits</h2></div>
        <Boundary a={sec}>
          {(s) => (
            <dl className="kv-grid">
              <dt>Security store</dt>
              <dd>
                {s.store}
                {s.store === "memory" && <span className="status-text-warn" style={{ marginLeft: 8 }}>NOT durable; set REDIS_URL</span>}
              </dd>
              <dt>MFA key (ZTF_MFA_KEY)</dt>
              <dd>{s.mfaConfigured ? <Pill kind="ok">configured</Pill> : <Pill kind="disabled">disabled</Pill>}</dd>
              <dt>Account HMAC key</dt>
              <dd>
                {s.accountHashConfigured
                  ? <><Pill kind="ok">configured</Pill> <span className="muted">(ZTF_ACCOUNT_HASH_KEY)</span></>
                  : <><Pill kind="warn">ephemeral</Pill> <span className="muted">Set ZTF_ACCOUNT_HASH_KEY in production</span></>}
              </dd>
              <dt>Step-up grant mode / TTL</dt>
              <dd className="tabular">{s.config.stepUpGrantMode ?? "optional"} / {s.config.stepUpGrantTtlSeconds ?? 60}s</dd>
              <dt>Sensitive action rules</dt>
              <dd className="tabular">{Object.keys(s.config.sensitiveActions ?? {}).length}</dd>
              <dt>Session idle timeout</dt><dd className="tabular">{s.config.idleTimeoutSeconds}s</dd>
              <dt>Session absolute timeout</dt><dd className="tabular">{s.config.absoluteTimeoutSeconds}s</dd>
              <dt>Max concurrent sessions</dt><dd className="tabular">{s.config.maxConcurrentSessions}</dd>
              <dt>MFA step-up TTL / trigger</dt><dd className="tabular">{s.config.stepUpTtlSeconds}s / from {s.config.stepUpAt} risk</dd>
              <dt>Brute-force limits</dt>
              <dd className="tabular">
                {s.config.attempts.maxPerPair} per IP+account · {s.config.attempts.maxPerAccount} per account · {s.config.attempts.maxPerIp} per IP (window {s.config.attempts.windowSeconds}s, lockout {s.config.attempts.lockoutSeconds}s)
              </dd>
            </dl>
          )}
        </Boundary>
      </section>
    </>
  );
}

// ------------------------------------------------------------------ shell
export function App() {
  const [authed, setAuthed] = useState(() => !!session.get());
  const [page, setPage] = useState<PageId>("overview");
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [accountOpen, setAccountOpen] = useState(false);

  const metaStatus = useAsync<PdsStatus | null>(() => (authed ? api.status() : Promise.resolve(null)), [authed, page]);
  const metaReady = useAsync<Readiness | null>(() => (authed ? api.readiness() : Promise.resolve(null)), [authed, page]);

  const currentNav = NAV_FLAT.find((n) => n.id === page) ?? NAV_FLAT[0]!;

  useEffect(() => {
    document.title = authed ? `${currentNav.label} | ZTF-JS Security Console` : "Sign In | ZTF-JS Security Console";
  }, [authed, currentNav.label]);

  useEffect(() => {
    if (!accountOpen) return;
    const onDoc = (e: MouseEvent) => {
      if (!(e.target instanceof Element) || !e.target.closest(".account-menu")) setAccountOpen(false);
    };
    document.addEventListener("mousedown", onDoc);
    return () => document.removeEventListener("mousedown", onDoc);
  }, [accountOpen]);

  if (!authed) return <Login onDone={() => setAuthed(true)} />;

  const logout = () => {
    session.clear();
    setAccountOpen(false);
    setPage("overview");
    setAuthed(false);
  };

  const selectPage = (id: PageId) => {
    setPage(id);
    setMobileNavOpen(false);
  };

  const pdsUp = !metaReady.error && metaReady.data?.httpStatus === 200;
  const pdsLabel = metaReady.error ? "Unavailable" : metaReady.data ? (pdsUp ? "Connected" : "Degraded") : "Checking...";
  const dotClass = metaReady.error ? "down" : metaReady.data ? (pdsUp ? "up" : "warn") : "";

  return (
    <div className="shell">
      <a href="#main-content" className="skip-link visually-hidden">Skip to main content</a>
      <div className={`sidebar-backdrop ${mobileNavOpen ? "open" : ""}`} onClick={() => setMobileNavOpen(false)} aria-hidden="true" />

      <nav className={`sidebar ${mobileNavOpen ? "open" : ""}`} aria-label="Primary">
        <div className="brand">
          <span className="brand-mark"><IconShield size={15} /></span>
          <div className="brand-text">
            <strong>ZTF-JS</strong>
            <span>Security Console</span>
          </div>
        </div>

        <div className="nav-scroll">
          {NAV_GROUPS.map((group) => (
            <div key={group.label}>
              <p className="nav-group-label">{group.label}</p>
              <ul className="nav-list">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  return (
                    <li key={item.id}>
                      <button
                        type="button"
                        className="nav-btn"
                        aria-current={page === item.id ? "page" : undefined}
                        onClick={() => selectPage(item.id)}
                      >
                        <Icon size={15} />
                        <span>{item.label}</span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </div>

        <div className="sidebar-footer">
          <div className="sidebar-status">
            <span className="conn">
              <i className={`status-dot ${dotClass}`} aria-hidden="true" />
              <span>{pdsLabel}</span>
            </span>
            <span className="tabular">{metaStatus.data ? `v${metaStatus.data.version}` : "—"}</span>
          </div>
          <button type="button" className="nav-signout" onClick={logout}>
            <IconLogout size={14} />
            <span>Sign out</span>
          </button>
        </div>
      </nav>

      <div className="workspace">
        <header className="topbar">
          <div className="topbar-left">
            <button type="button" className="mobile-menu-btn" aria-label="Toggle navigation menu" onClick={() => setMobileNavOpen((o) => !o)}>
              <IconMenu size={16} />
            </button>
            <div className="breadcrumb" aria-label="Breadcrumb">
              <span>{currentNav.group}</span>
              <span aria-hidden="true">/</span>
              <strong>{currentNav.label}</strong>
            </div>
          </div>

          <div className="topbar-right">
            <div className={`conn-badge ${metaReady.error ? "down" : pdsUp ? "up" : ""}`} title="Policy Decision Service readiness">
              <i className={`status-dot ${dotClass}`} aria-hidden="true" />
              <span>PDS: {pdsLabel}</span>
            </div>

            <div className="account-menu">
              <button
                type="button"
                className="account-btn"
                aria-expanded={accountOpen}
                onClick={() => setAccountOpen((o) => !o)}
              >
                <IconUserCircle size={15} />
                <span>Console session</span>
                <IconChevronDown size={13} />
              </button>
              {accountOpen && (
                <div className="account-popover">
                  <div className="account-popover-meta">
                    <strong>API key authentication</strong>
                    Stored in sessionStorage (this tab only). Permissions enforced by PDS.
                  </div>
                  <button type="button" className="btn danger" style={{ width: "100%" }} onClick={logout}>
                    <IconLogout size={14} /> Sign out
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        <main id="main-content" className="main-content" tabIndex={-1}>
          {page === "overview" && <Overview onNavigate={selectPage} />}
          {page === "decisions" && (
            <AuditView
              title="Access Decisions"
              subtitle="Policy evaluation outcomes returned to connected applications."
              base={{ eventType: "decision" }}
            />
          )}
          {page === "audit" && (
            <AuditView
              title="Audit Logs"
              subtitle="Investigation log of decisions, authentication failures, policy changes, and security events."
              base={{}}
            />
          )}
          {page === "policies" && <Policies />}
          {page === "risk" && <Risk />}
          {page === "users" && <Users />}
          {page === "security" && <SecurityEventsView />}
          {page === "devices" && <Devices />}
          {page === "sessions" && <Sessions />}
          {page === "health" && <Health />}
          {page === "config" && <Config />}
        </main>
      </div>
    </div>
  );
}
