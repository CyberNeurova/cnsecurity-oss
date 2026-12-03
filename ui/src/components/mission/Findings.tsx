import { FileRef, OpenFile, parseFileRef } from '../FileRef';
import { Menu, type MenuItem } from '../Menu';
import { useAsk } from '../AskMenu';
import { describeFinding } from '../../lib/viewdata';
import { useEffect, useRef, useState, useContext } from 'react';
import { api } from '../../api/client';
import type { Exchange, Finding, FindingState, Header } from '../../api/types';
import { DISMISSED_STATUSES, SEVERITIES, isProven, severityOf, type Severity } from '../../lib/format';
import { t } from '../../lib/i18n';
import { Icon, type IconName } from '../Icon';
import { Picker } from '../Picker';
import { FindingPath } from '../FindingPath';
import { ProgramReview } from './ProgramReview';

/** A person's call on a finding (kept by the server beside the findings log). */
const TRIAGE_VALUES = ['new', 'confirmed', 'false_positive', 'duplicate', 'fixed', 'accepted_risk'] as const;
function triageOptions() {
  return TRIAGE_VALUES.map((value) => ({ value, label: t(`findings.triage.${value}`), hint: t(`findings.triage.${value}Hint`) }));
}
function sevLabel(s: Severity): string {
  return t(`findings.sev.${s}`);
}
const DISMISSED = DISMISSED_STATUSES;

/** What the server's proof check means, for a badge. */
function proofBadge(f: Finding): { cls: string; label: string } | null {
  switch (f.proof?.state) {
    case 'verified': return { cls: 'proof-ok', label: t('findings.proofProven') };
    case 'not_found': case 'no_request': return { cls: 'proof-bad', label: t('findings.proofMismatch') };
    case 'no_traffic': return { cls: 'proof-none', label: t('findings.proofUnchecked') };
    default: return null;
  }
}

const ACTIVE_STATES: FindingState[] = ['new', 'open', 'regressed'];
function stateLabel(s: FindingState): string {
  return t(`findings.state.${s}`);
}

function stateOf(f: Finding): FindingState {
  return f.state ?? 'open';
}

function isActive(f: Finding): boolean {
  return ACTIVE_STATES.includes(stateOf(f)) && !DISMISSED.includes(f.status ?? 'new');
}

/** An info finding records a fact; there is nothing to fix, so it is "noted", not "open". */
function badgeOf(f: Finding): { cls: string; label: string } {
  const state = stateOf(f);
  if (severityOf(f.severity) === 'info' && ACTIVE_STATES.includes(state)) return { cls: 'state-noted', label: t('findings.noted') };
  return { cls: `state-${state}`, label: stateLabel(state) };
}

function Field({ title, text, code }: { title: string; text?: string; code?: boolean }) {
  const [copied, setCopied] = useState(false);
  if (!text) return null;
  return (
    <div className={'f-field' + (code ? ' is-code' : '')}>
      <h4>{title}
        {code && (
          <button type="button" className="icon-btn xs f-copy" title={t('findings.pg.copy')} aria-label={t('findings.pg.copy')}
                  onClick={() => navigator.clipboard?.writeText(text).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1200); }, () => {})}>
            <Icon name={copied ? 'ok' : 'copy'} size={12} />
          </button>
        )}
      </h4>
      {code ? <pre className="block">{text}</pre> : <p>{text}</p>}
    </div>
  );
}

// ── HTTP Inspector ────────────────────────────────────────────────────────────

function fmtHeaderLines(hs: Header[]): string {
  return hs.map((h) => `${h.name}: ${h.value}`).join('\n');
}

function fmtRequest(method: string, url: string, headers: Header[], body: string | null): string {
  let startLine: string;
  try {
    const u = new URL(url);
    const path = u.pathname + u.search + u.hash || '/';
    startLine = `${method} ${path} HTTP/1.1\nHost: ${u.host}`;
  } catch {
    startLine = `${method} ${url} HTTP/1.1`;
  }
  const filtered = headers.filter((h) => h.name.toLowerCase() !== 'host');
  const headerBlock = filtered.length ? '\n' + fmtHeaderLines(filtered) : '';
  return startLine + headerBlock + '\n\n' + (body ?? '');
}

function fmtResponse(status: number | null, statusText: string, headers: Header[], body: string | null): string {
  const startLine = `HTTP/1.1 ${status ?? '???'} ${statusText}`;
  const headerBlock = headers.length ? '\n' + fmtHeaderLines(headers) : '';
  return startLine + headerBlock + '\n\n' + (body ?? '');
}

function applyEdits(x: Exchange): { method: string; url: string; headers: Header[]; body: string | null } {
  const e = x.edits ?? {};
  const method = e.method ?? x.method;
  const url = e.url ?? x.url;
  let headers = [...x.requestHeaders];
  if (e.headers) {
    for (const [name, val] of Object.entries(e.headers)) {
      if (val === null) {
        headers = headers.filter((h) => h.name.toLowerCase() !== name.toLowerCase());
      } else {
        const idx = headers.findIndex((h) => h.name.toLowerCase() === name.toLowerCase());
        if (idx >= 0) headers[idx] = { name: headers[idx].name, value: val };
        else headers.push({ name, value: val });
      }
    }
  }
  const body = e.body !== undefined ? e.body : x.requestBody;
  return { method, url, headers, body };
}

function statusClass(status: number | null): string {
  if (!status) return '';
  if (status >= 500) return 'http-5xx';
  if (status >= 400) return 'http-4xx';
  if (status >= 300) return 'http-3xx';
  return 'http-2xx';
}

function HttpPane({ label, raw, statusCls }: { label: string; raw: string; statusCls?: string }) {
  return (
    <div className="http-pane">
      <div className={`http-pane-label${statusCls ? ' ' + statusCls : ''}`}>{label}</div>
      <pre className="http-raw">{raw.trim()}</pre>
    </div>
  );
}

function HttpInspector({ project, run, requestN, poc }: {
  project: string;
  run: string;
  requestN: number;
  poc?: string;
}) {
  const [exchange, setExchange] = useState<Exchange | null>(null);
  const [loading, setLoading] = useState(true);
  const [tab, setTab] = useState<'original' | 'exploit'>('original');
  const fetched = useRef(false);

  useEffect(() => {
    if (fetched.current) return;
    fetched.current = true;
    api.exchange(project, run, requestN)
      .then(setExchange)
      .catch(() => {})
      .finally(() => setLoading(false));
  }, [project, run, requestN]);

  if (loading) {
    return <div className="http-loading">Loading request #{requestN}…</div>;
  }

  if (!exchange) {
    if (poc) return <Field title="Proof of Concept" text={poc} code />;
    return null;
  }

  const hasExploit = exchange.edits != null;
  const origReq = fmtRequest(exchange.method, exchange.url, exchange.requestHeaders, exchange.requestBody);
  const resp = fmtResponse(exchange.status, exchange.statusText, exchange.responseHeaders, exchange.responseBody);
  let exploitReq = '';
  if (hasExploit) {
    const { method, url, headers, body } = applyEdits(exchange);
    exploitReq = fmtRequest(method, url, headers, body);
  }

  const showReq = tab === 'exploit' && hasExploit ? exploitReq : origReq;

  return (
    <div className="http-inspector">
      {hasExploit && (
        <div className="http-tabs">
          <button type="button" className={tab === 'original' ? 'active' : ''} onClick={() => setTab('original')}>
            Original
          </button>
          <button type="button" className={tab === 'exploit' ? 'active' : ''} onClick={() => setTab('exploit')}>
            Exploit
          </button>
        </div>
      )}
      <div className="http-panes">
        <HttpPane label={tab === 'exploit' && hasExploit ? 'Modified Request' : 'Request'} raw={showReq} />
        <HttpPane label={`Response · ${exchange.status ?? '???'}`} raw={resp} statusCls={statusClass(exchange.status)} />
      </div>
    </div>
  );
}

/** The browser request a finding's proof names ("request #7"), if any. */
export function requestOf(f: Finding): number | null {
  for (const text of [f.evidence, f.poc, f.description]) {
    const m = text?.match(/\b(?:request|exchange)\s*#(\d+)/i);
    if (m) return Number(m[1]);
  }
  return null;
}

function FindingCard({ finding, project, onRetest, onOpenRequest, titleOf }: {
  finding: Finding;
  project?: string;
  onRetest?: (f: Finding) => void;
  onOpenRequest?: (f: Finding, n: number) => void;
  titleOf: (id: string) => string | undefined;
}) {
  const [f, setF] = useState(finding);
  useEffect(() => setF(finding), [finding]);
  const [saving, setSaving] = useState(false);
  const [reviewing, setReviewing] = useState(false);
  const where = f.project ?? project;
  const triage = async (status: string) => {
    if (!where || !f.id) return;
    setSaving(true);
    try { await api.setFindingStatus(where, f.id, status); setF({ ...f, status }); } finally { setSaving(false); }
  };
  const proof = proofBadge(f);
  const reqN = f.proof_request ?? requestOf(f);
  const sev = severityOf(f.severity);
  const state = stateOf(f);
  const codeAt = parseFileRef(f.target ?? '');
  const sub = [f.project, f.category, codeAt ? '' : f.target].filter(Boolean).join(' · ');
  const canRetest = onRetest && sev !== 'info' && (state === 'open' || state === 'regressed' || state === 'new');
  const badge = badgeOf(f);
  const needsProof = ['critical', 'high', 'medium'].includes(sev) && !f.poc && !f.evidence;

  // Right-click: the card's actions in one menu, like a chat row's.
  const [menu, setMenu] = useState<{ x: number; y: number } | null>(null);
  const openFile = useContext(OpenFile);
  const copyText = [f.title, f.target, f.description, f.evidence].filter(Boolean).join('\n\n');
  const ask = useAsk();
  const about = { label: f.title ?? t('findings.untitled'), data: describeFinding(f) };
  const menuItems: MenuItem[] = [
    ...(ask ? [
      { label: t('ask.explain'), icon: 'info' as const, onSelect: () => ask(about, 'explain') },
      { label: t('ask.fix'), icon: 'pencil' as const, onSelect: () => ask(about, 'fix') },
      { label: t('ask.custom'), icon: 'chat' as const, onSelect: () => ask(about, 'custom') },
    ] : []),
    ...(canRetest ? [{ label: t('session2.retest'), icon: 'refresh' as const, onSelect: () => onRetest!(f) }] : []),
    ...(codeAt && openFile ? [{ label: t('files.open'), icon: 'code' as const, onSelect: () => openFile(codeAt.path, codeAt.line) }] : []),
    ...(reqN != null && onOpenRequest && f.run ? [{ label: t('findings.menuOpenRequest', { n: reqN }), icon: 'globe' as const, onSelect: () => onOpenRequest(f, reqN) }] : []),
    { label: t('findings.menuCopy'), icon: 'copy', onSelect: () => { navigator.clipboard?.writeText(copyText).catch(() => {}); } },
    ...(where && f.id ? triageOptions().filter((o) => o.value !== (f.status ?? 'new')).map((o, i) => ({
      label: o.label, icon: (o.value === 'false_positive' || o.value === 'duplicate' ? 'close' : o.value === 'confirmed' ? 'ok' : 'flag') as IconName,
      separated: i === 0, onSelect: () => { void triage(o.value); },
    })) : []),
  ];

  return (
    <details className={`finding sev-${sev}${DISMISSED.includes(f.status ?? '') ? ' dismissed' : ''}`} data-ask={about.label} data-ask-data={about.data}
             onContextMenu={(e) => { if ((e.target as HTMLElement).closest('summary')) { e.preventDefault(); setMenu({ x: e.clientX, y: e.clientY }); } }}>
      {menu && <Menu x={menu.x} y={menu.y} label={f.title ?? t('findings.untitled')} items={menuItems} onClose={() => setMenu(null)} />}
      <summary>
        <span className="sev">{sevLabel(sev)}</span>
        <h3>{f.title || t('findings.untitled')}</h3>
        {proof && <span className={`proof-badge ${proof.cls}`} title={f.proof?.reason}>{proof.label}</span>}
        {f.status && f.status !== 'new'
          ? <span className="state-badge state-triage">{triageOptions().find((o) => o.value === f.status)?.label ?? f.status}</span>
          : <span className={`state-badge ${badge.cls}`}>{badge.label}</span>}
        {sub && <div className="sub">{sub}</div>}
        {codeAt && <FileRef path={codeAt.path} line={codeAt.line}><span className="file-ref-label">{f.target}</span></FileRef>}
      </summary>
      <div className="body">
        <Field title={t('findings.what')} text={f.description} />
        {f.path && f.path.length > 0 && where && (
          <div className="f-field"><h4>{t('path.title')}</h4><FindingPath project={where} path={f.path} /></div>
        )}
        <Field title={t('findings.impact')} text={f.business_impact} />
        {reqN != null && where && f.run
          ? <HttpInspector project={where} run={f.run} requestN={reqN} poc={f.poc ?? undefined} />
          : (
            <>
              <Field title={t('findings.poc')} text={f.poc} code />
              <Field title={t('findings.evidence')} text={f.evidence} code />
            </>
          )
        }
        {f.proof_quote && (
          <div className={'f-field f-proof ' + (proof?.cls ?? '')}>
            <h4>{t('findings.quoted', { n: f.proof_request ?? '' })}</h4>
            <pre className="block">{f.proof_quote}</pre>
            {f.proof && <p className="hint">{f.proof.state === 'verified' ? '✓ ' : ''}{f.proof.reason}.</p>}
          </div>
        )}
        {f.duplicate_of && (
          <p className="hint">{t('findings.duplicateOf', { title: titleOf(f.duplicate_of) ?? t('findings.earlierFinding') })}</p>
        )}
        <Field title={t('findings.fix')} text={f.remediation} />
        {needsProof && <p className="finding-no-proof">{t('findings.noProof')}</p>}
        {!f.description && !f.poc && !f.evidence && !f.remediation && !needsProof && <p className="hint">{t('findings.noDetail')}</p>}
        {(canRetest || (onOpenRequest && reqN != null) || (where && f.id)) && (
          <div className="finding-actions">
            {where && f.id && (
              <div className="f-triage">
                <Picker name={t('findings.triage')} value={f.status ?? 'new'} options={triageOptions()} onChange={triage} disabled={saving} />
              </div>
            )}
            {onOpenRequest && reqN != null && (
              <button type="button" className="btn small outline" onClick={() => onOpenRequest(f, reqN)}>
                <Icon name="globe" size={13} />{t('findings.openRequest', { n: reqN })}
              </button>
            )}
            {canRetest && (
              <button type="button" className="btn small outline" onClick={() => onRetest!(f)}>
                {t('findings.retest')}
              </button>
            )}
            {where && f.id && sev !== 'info' && (
              <button type="button" className="btn small outline" aria-expanded={reviewing} onClick={() => setReviewing((v) => !v)}>
                <Icon name="flag" size={13} />{t('findings.checkProgram')}
              </button>
            )}
          </div>
        )}
        {reviewing && where && f.id && <ProgramReview project={where} finding={f.id} />}
      </div>
    </details>
  );
}

/** Download the project's findings in `format` (dismissed ones left out). */
async function download(project: string, format: 'json' | 'csv' | 'zip') {
  const blob = await api.exportFindings(project, format);
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `${project}-findings.${format}`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

/** Info items: facts the agents recorded (pages captured, notes, references).
 * Reviewed here, apart from findings, and never counted as findings. */
export function InfoReview({ items, project, onOpenRequest }: {
  items: Finding[];
  project?: string;
  onOpenRequest?: (f: Finding, n: number) => void;
}) {
  const titleOf = (id: string) => items.find((x) => x.id === id)?.title;
  return (
    <div className="info-review">
      <p className="hint info-review-lede"><Icon name="info" size={13} />{t('findings.infoLede')}</p>
      {items.length === 0 ? (
        <div className="card empty"><strong>{t('findings.infoNone')}</strong></div>
      ) : (
        <div className="findings">
          {items.map((f, i) => <FindingCard key={f.id ?? `i-${i}`} finding={f} project={project} titleOf={titleOf} onOpenRequest={onOpenRequest} />)}
        </div>
      )}
    </div>
  );
}

export function Findings({ findings, over, everywhere = false, onRetest, onOpenRequest, project, infoCount = 0, onShowInfo }: {
  findings: Finding[];
  over: boolean;
  /** Every project's findings (the Findings page), not one run's. */
  everywhere?: boolean;
  onRetest?: (f: Finding) => void;
  onOpenRequest?: (f: Finding, n: number) => void;
  /** The project they belong to: lets a person triage and export them. */
  project?: string;
  /** Info items kept apart from these, and where to review them. */
  infoCount?: number;
  onShowInfo?: () => void;
}) {
  const titleOf = (id: string) => findings.find((x) => x.id === id)?.title;
  // Only proven findings count; the others wait apart for a retest or a dismissal.
  const unproven = findings.filter((f) => !isProven(f));
  const all = findings;
  findings = findings.filter(isProven);
  const proven = findings.length;
  const [showUnproven, setShowUnproven] = useState(false);
  const [sevFilter, setSevFilter] = useState<Severity | 'all'>('all');
  const [groupFilter, setGroupFilter] = useState<'all' | 'active' | 'resolved'>('all');

  const sorted = [...findings].sort(
    (a, b) => SEVERITIES.indexOf(severityOf(a.severity)) - SEVERITIES.indexOf(severityOf(b.severity)),
  );

  const counts = Object.fromEntries(
    SEVERITIES.map((s) => [s, sorted.filter((f) => severityOf(f.severity) === s).length]),
  ) as Record<Severity, number>;
  const total = Math.max(1, sorted.length);

  const stateCounts: Partial<Record<FindingState, number>> = {};
  for (const f of sorted) {
    const s = stateOf(f);
    stateCounts[s] = (stateCounts[s] ?? 0) + 1;
  }

  const active = sorted.filter(isActive);
  const resolved = sorted.filter((f) => !isActive(f));

  const matchesSev = (f: Finding) => sevFilter === 'all' || severityOf(f.severity) === sevFilter;
  const matchesGroup = (f: Finding) => {
    if (groupFilter === 'active') return isActive(f);
    if (groupFilter === 'resolved') return !isActive(f);
    return true;
  };

  // Active/Resolved filters and labels only help when both kinds exist.
  const both = active.length > 0 && resolved.length > 0;
  const shownActive = active.filter((f) => matchesSev(f) && matchesGroup(f));
  const shownResolved = resolved.filter((f) => matchesSev(f) && matchesGroup(f));

  return (
    <div className="split">
      <section className="card">
        <div className="card-head"><h2>{t('findings.bySeverity')}</h2></div>
        <div className="card-body sevbars">
          {SEVERITIES.filter((s) => s !== 'info').map((s) => (
            <div key={s} className={'sevbar sev-' + s}>
              <span>{sevLabel(s)}</span>
              <div className="bar"><i style={{ width: `${(counts[s] / total) * 100}%` }} /></div>
              <b>{counts[s]}</b>
            </div>
          ))}
        </div>
        {infoCount > 0 && (
          <div className="card-body info-note">
            <Icon name="info" size={13} />
            <span>{t('findings.infoKept', { n: infoCount })}</span>
            {onShowInfo && <button type="button" className="link-btn" onClick={onShowInfo}>{t('findings.infoOpen')}</button>}
          </div>
        )}
        {sorted.length > 0 && (
          <div className="card-body state-tally">
            <span className="proof-badge proof-ok">{t('findings.provenN', { n: proven })}</span>
            <span className="hint">{t('findings.provenHint')}</span>
          </div>
        )}
        {project && sorted.length > 0 && (
          <div className="card-body f-export">
            <span className="hint">{t('findings.export')}</span>
            <button type="button" className="link-btn" onClick={() => download(project, 'zip')} title={t('findings.zipHint')}>{t('findings.zip')}</button>
            <button type="button" className="link-btn" onClick={() => download(project, 'csv')}>CSV</button>
            <button type="button" className="link-btn" onClick={() => download(project, 'json')}>JSON</button>
          </div>
        )}
        {Object.keys(stateCounts).length > 1 && (
          <div className="card-body state-tally">
            {(['new', 'open', 'regressed', 'fixed', 'verified'] as FindingState[])
              .filter((s) => stateCounts[s])
              .map((s) => (
                <span key={s} className={`state-badge state-${s}`}>
                  {stateCounts[s]} {stateLabel(s)}
                </span>
              ))}
          </div>
        )}
      </section>

      <div>
        {sorted.length > 0 && (
          <div className="filters" style={{ marginBottom: '0.75rem' }}>
            <button type="button" className="filter" aria-pressed={groupFilter === 'all'}
                    onClick={() => setGroupFilter('all')}>
              {t('findings.filterAll', { n: sorted.length })}
            </button>
            {both && (
              <>
                <button type="button" className="filter" aria-pressed={groupFilter === 'active'}
                        onClick={() => setGroupFilter('active')}>
                  {t('findings.filterActive', { n: active.length })}
                </button>
                <button type="button" className="filter" aria-pressed={groupFilter === 'resolved'}
                        onClick={() => setGroupFilter('resolved')}>
                  {t('findings.filterResolved', { n: resolved.length })}
                </button>
              </>
            )}
            <span className="filter-sep" />
            {SEVERITIES.filter((s) => counts[s] > 0).map((s) => (
              <button key={s} type="button" className="filter" aria-pressed={sevFilter === s}
                      onClick={() => setSevFilter((f) => f === s ? 'all' : s)}>
                {sevLabel(s)} {counts[s]}
              </button>
            ))}
          </div>
        )}

        <div className="findings">
          {shownActive.length > 0 && (
            <div className="finding-group">
              {groupFilter === 'all' && both && (
                <div className="group-label">{t('findings.groupActive')} <span className="count">{active.length}</span></div>
              )}
              {shownActive.map((f, i) => (
                <FindingCard key={f.id ?? `a-${i}`} finding={f} project={project} titleOf={titleOf} onRetest={onRetest} onOpenRequest={onOpenRequest} />
              ))}
            </div>
          )}

          {shownResolved.length > 0 && (
            <div className="finding-group resolved">
              {groupFilter === 'all' && both && (
                <div className="group-label">{t('findings.groupResolved')} <span className="count">{resolved.length}</span></div>
              )}
              {shownResolved.map((f, i) => (
                <FindingCard key={f.id ?? `r-${i}`} finding={f} project={project} titleOf={titleOf} onRetest={onRetest} onOpenRequest={onOpenRequest} />
              ))}
            </div>
          )}
        </div>

        {sorted.length === 0 && (
          <div className="card empty">
            {unproven.length > 0 ? (
              <><strong>{t('findings.emptyProven')}</strong>{t('findings.emptyProvenHint')}</>
            ) : (
              <><strong>{over ? t('findings.emptyOver') : t('findings.emptyLive')}</strong>
                {everywhere ? t('findings.emptyAllHint') : over ? t('findings.emptyOverHint') : t('findings.emptyLiveHint')}</>
            )}
          </div>
        )}

        {unproven.length > 0 && (
          <div className="finding-group unproven">
            <button type="button" className="group-label unproven-toggle" aria-expanded={showUnproven} onClick={() => setShowUnproven((v) => !v)}>
              <Icon name={showUnproven ? 'down' : 'chevron'} size={13} />{t('findings.unprovenTitle')} <span className="count">{unproven.length}</span>
            </button>
            <p className="hint unproven-hint">{t('findings.unprovenHint')}</p>
            {showUnproven && unproven.map((f, i) => (
              <FindingCard key={f.id ?? `u-${i}`} finding={f} project={project} titleOf={(id) => all.find((x) => x.id === id)?.title} onRetest={onRetest} onOpenRequest={onOpenRequest} />
            ))}
          </div>
        )}

      </div>
    </div>
  );
}
