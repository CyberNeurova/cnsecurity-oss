import { useEffect, useMemo, useState } from 'react';
import { api } from '../api/client';
import type { Finding, ProjectAssets, ProjectSession, RunModeId, Session } from '../api/types';
import { ago, isInfo, isOpenFinding, isProven, SEVERITIES, severityOf } from '../lib/format';
import { t } from '../lib/i18n';
import { RUN_MODES, STATUS, asShownMode } from '../lib/modes';
import { go, paths } from '../lib/routes';
import { compareFindings, scansOf, type Compared } from '../lib/targets';
import { Icon } from './Icon';
import { SevMark } from './SevMark';
import { SkeletonLines } from './Skeleton';

const SHOWN = ['critical', 'high', 'medium', 'low'] as const;
const counted = (f: Finding) => !isInfo(f) && isProven(f);
const keyOf = (s: ProjectSession) => `${s.project}/${s.id}`;

/** One target (a host) across every scan of it: what was found, where it
 * stands now, and run again, compare, stop. */
export function TargetPage({ host, all, onChanged }: { host: string; all: ProjectSession[]; onChanged: () => void }) {
  const scans = useMemo(() => scansOf(all, host), [all, host]);
  const [findings, setFindings] = useState<Finding[] | null>(null);
  const [again, setAgain] = useState<ProjectSession | null>(null);
  const [comparing, setComparing] = useState(false);
  const [error, setError] = useState('');
  useEffect(() => { api.allFindings().then(setFindings, () => setFindings([])); }, [host, all.length]);

  const ids = new Set(scans.map(keyOf));
  const mine = (findings ?? []).filter((f) => f.project && f.session && ids.has(`${f.project}/${f.session}`));
  const ofScan = (s: ProjectSession) => mine.filter((f) => f.project === s.project && f.session === s.id);
  const open = mine.filter(isOpenFinding);
  const fixed = mine.filter((f) => !isInfo(f) && (f.state === 'fixed' || f.state === 'verified'));
  const running = scans.filter((s) => s.status === 'running');
  // The projects these scans are in, by name (a few), else how many.
  const names = [...new Set(scans.map((s) => s.project))];
  const projects = names.length <= 3 ? names.join(', ') : `${names.slice(0, 3).join(', ')} +${names.length - 3}`;

  const stop = async (s: ProjectSession) => {
    if (!s.run) return;
    try { await api.cancel(s.run); onChanged(); } catch (e) { setError((e as Error).message); }
  };

  return (
    <div className="page">
      <header className="page-head">
        <div>
          <span className="proj-kind">{t('scan.kind')}</span>
          <h1>{host}</h1>
          <p className="page-lede">
            {t(scans.length === 1 ? 'scan.lineOne' : 'scan.line', { n: scans.length, projects })}
            {scans[0] ? ' · ' + t('scan.lastTested', { when: ago(scans[0].updated) }) : ''}
          </p>
        </div>
        <div className="page-actions">
          {running.length > 0 && (
            <button type="button" className="btn outline small danger" onClick={() => running.forEach((s) => void stop(s))}>
              <Icon name="pause" size={13} />{t('scan.stop')}
            </button>
          )}
          <button type="button" className="btn outline small" disabled={scans.length < 2} aria-expanded={comparing} onClick={() => setComparing((v) => !v)}>
            <Icon name="table" size={13} />{t('scan.compare')}
          </button>
          <button type="button" className="btn small" disabled={!scans[0]} onClick={() => setAgain(scans[0])}>
            <Icon name="refresh" size={13} />{t('scan.runAgain')}
          </button>
        </div>
      </header>
      {error && <div className="notice" role="alert">{error}</div>}

      <section className="dash-tiles" aria-label={t('scan.stateNow')}>
        {SHOWN.map((sev) => (
          <div key={sev} className={'dash-tile ' + sev}>
            <span className="dash-tile-top"><SevMark severity={sev} />{t(`findings.sev.${sev}` as Parameters<typeof t>[0])}</span>
            <strong>{findings ? open.filter((f) => severityOf(f.severity) === sev).length : '–'}</strong>
          </div>
        ))}
      </section>
      {findings && fixed.length > 0 && <p className="hint">{t('scan.fixedN', { n: fixed.length })}</p>}

      {again && <RunAgain scan={again} onClose={() => setAgain(null)} onStarted={onChanged} />}
      {comparing && scans.length >= 2 && <Compare scans={scans} findings={mine} onClose={() => setComparing(false)} />}

      <section className="panel">
        <h2 className="panel-title">{t('scan.scans')}<span className="panel-n">{scans.length}</span></h2>
        {scans.length === 0 ? <p className="panel-empty">{t('scan.none')}</p> : (
          <ul className="rows">
            {scans.map((s) => {
              const n = ofScan(s).filter(counted).length;
              return (
                <li key={keyOf(s)} className="row-wrap">
                  <button type="button" className="row" onClick={() => go(paths.session(s.project, s.id))}>
                    <span className={'state-dot ' + ((s.waiting ?? 0) > 0 ? 'warn' : s.status)} aria-hidden="true" />
                    <span className="row-text">
                      <span className="row-title">{s.title}</span>
                      <small>{s.project} · {t(`nav.${asShownMode(s.mode) ?? 'security'}` as Parameters<typeof t>[0])} · {new Date(s.updated * 1000).toLocaleString()}</small>
                    </span>
                    <span className="row-note">{t(n === 1 ? 'scan.findingsOne' : 'scan.findingsN', { n })}</span>
                    <span className={'pill ' + STATUS[s.status].pill}><span className="dot" />{STATUS[s.status].label}</span>
                  </button>
                  <span className="row-actions">
                    {s.status === 'running'
                      ? <button type="button" className="btn outline small" onClick={() => void stop(s)}>{t('scan.stop')}</button>
                      : <button type="button" className="btn outline small" onClick={() => setAgain(s)}>{t('scan.runAgain')}</button>}
                  </span>
                </li>
              );
            })}
          </ul>
        )}
      </section>

      {findings === null && <SkeletonLines rows={3} label={t('projects.loading')} />}
    </div>
  );
}

/** Start a new session like an earlier scan: same target, scope, request,
 * mode and approvals, each editable first. */
function RunAgain({ scan, onClose, onStarted }: { scan: ProjectSession; onClose: () => void; onStarted: () => void }) {
  const [base, setBase] = useState<Session | null>(null);
  const [form, setForm] = useState({ request: '', target: '', scope: '', run_mode: 'autonomous' as RunModeId });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  useEffect(() => {
    api.session(scan.project, scan.id).then((s) => {
      setBase(s);
      setForm({ request: s.turns[0]?.request ?? '', target: s.target, scope: s.scope, run_mode: (s.run_mode || 'autonomous') as RunModeId });
    }, (e) => setError((e as Error).message));
  }, [scan.project, scan.id]);

  const start = async () => {
    if (!base) return;
    setBusy(true);
    setError('');
    try {
      const started = await api.startSession(scan.project, {
        request: form.request, target: form.target, scope: form.scope, mode: base.mode || null, profile: base.profile || null,
        run_mode: form.run_mode, model: null, time_limit_secs: null,
      });
      onStarted();
      go(paths.session(scan.project, started.session.id));
    } catch (e) {
      setError((e as Error).message);
      setBusy(false);
    }
  };

  return (
    <section className="panel run-again" aria-label={t('scan.runAgain')}>
      <h2 className="panel-title"><Icon name="refresh" size={14} />{t('scan.againTitle', { title: scan.title })}
        <button type="button" className="icon-btn xs panel-link" aria-label={t('set.close')} onClick={onClose}><Icon name="bad" size={13} /></button>
      </h2>
      {!base && !error ? <div className="panel-pad"><SkeletonLines rows={3} /></div> : (
        <div className="panel-pad again-form">
          <p className="hint">{t('scan.againHint', { project: scan.project })}</p>
          <label><span>{t('scan.request')}</span>
            <textarea rows={3} value={form.request} onChange={(e) => setForm({ ...form, request: e.target.value })} /></label>
          <div className="again-row">
            <label><span>{t('scan.target')}</span><input value={form.target} onChange={(e) => setForm({ ...form, target: e.target.value })} /></label>
            <label><span>{t('scan.approvals')}</span>
              <select value={form.run_mode} onChange={(e) => setForm({ ...form, run_mode: e.target.value as RunModeId })}>
                {RUN_MODES.map((m) => <option key={m.id} value={m.id}>{m.label}</option>)}
              </select></label>
          </div>
          <label><span>{t('scan.scope')}</span>
            <textarea rows={2} value={form.scope} onChange={(e) => setForm({ ...form, scope: e.target.value })} /></label>
          {error && <div className="notice" role="alert">{error}</div>}
          <div className="again-foot">
            <span className="hint">{t('projects.authorizedOnly')}</span>
            <button type="button" className="btn small" disabled={busy || !form.target.trim() || !form.scope.trim()} onClick={() => void start()}>
              {busy ? t('scan.starting') : t('scan.startNew')}<Icon name="arrow" size={13} />
            </button>
          </div>
        </div>
      )}
    </section>
  );
}

/** Two scans side by side: findings (new, still open, back, fixed, not found
 * again), assets that appeared, and the checks each one ran. */
function Compare({ scans, findings, onClose }: { scans: ProjectSession[]; findings: Finding[]; onClose: () => void }) {
  // Oldest first in the pickers' default: the earlier of the last two, then the later.
  const [a, setA] = useState(keyOf(scans[1]));
  const [b, setB] = useState(keyOf(scans[0]));
  const scanA = scans.find((s) => keyOf(s) === a)!;
  const scanB = scans.find((s) => keyOf(s) === b)!;
  const [earlier, later] = scanA.updated <= scanB.updated ? [scanA, scanB] : [scanB, scanA];
  const pick = (s: ProjectSession) => findings.filter((f) => f.project === s.project && f.session === s.id && counted(f));
  const result: Compared = compareFindings(pick(earlier), pick(later));
  const [windows, setWindows] = useState<{ assets: ProjectAssets | null; from: Record<string, number> } | null>(null);
  useEffect(() => {
    let live = true;
    Promise.all([api.session(earlier.project, earlier.id), api.session(later.project, later.id), api.assets(later.project).catch(() => null)])
      .then(([e, l, assets]) => {
        if (!live) return;
        const start = (s: Session) => Math.min(...s.turns.map((x) => x.created).filter(Boolean), s.created);
        setWindows({ assets, from: { [keyOf(earlier)]: start(e), [keyOf(later)]: start(l) } });
      }, () => live && setWindows({ assets: null, from: {} }));
    return () => { live = false; };
  }, [earlier, later]);

  // What each scan checked: the asset checks done between its start and its last activity.
  const checksIn = (s: ProjectSession) => {
    const from = windows?.from[keyOf(s)] ?? 0;
    const out = new Map<string, number>();
    for (const asset of windows?.assets?.assets ?? []) {
      for (const [check, r] of Object.entries(asset.tested)) {
        if (r.at >= from && r.at <= s.updated + 60) out.set(check, (out.get(check) ?? 0) + 1);
      }
    }
    return [...out.entries()].sort((x, y) => y[1] - x[1]);
  };
  const appeared = (windows?.assets?.assets ?? []).filter((x) => (x.first_seen ?? 0) > earlier.updated && (x.first_seen ?? 0) <= later.updated + 60);

  const option = (s: ProjectSession) => <option key={keyOf(s)} value={keyOf(s)}>{new Date(s.updated * 1000).toLocaleDateString()} · {s.title}</option>;
  const group = (label: string, list: Finding[], cls: string) => (
    <div className={'cmp-group ' + cls}>
      <h3>{label}<span className="panel-n">{list.length}</span></h3>
      {list.length === 0 ? <p className="hint">{t('scan.cmpNone')}</p> : (
        <ul>{list.sort((x, y) => SEVERITIES.indexOf(severityOf(x.severity)) - SEVERITIES.indexOf(severityOf(y.severity))).map((f, i) => (
          <li key={(f.id ?? '') + i}><SevMark severity={f.severity} /><span>{f.title}</span></li>
        ))}</ul>
      )}
    </div>
  );

  return (
    <section className="panel compare" aria-label={t('scan.compare')}>
      <h2 className="panel-title"><Icon name="table" size={14} />{t('scan.compare')}
        <button type="button" className="icon-btn xs panel-link" aria-label={t('set.close')} onClick={onClose}><Icon name="bad" size={13} /></button>
      </h2>
      <div className="panel-pad cmp-body">
        <div className="cmp-pick">
          <label><span>{t('scan.earlier')}</span><select value={a} onChange={(e) => setA(e.target.value)}>{scans.map(option)}</select></label>
          <Icon name="arrow" size={13} />
          <label><span>{t('scan.later')}</span><select value={b} onChange={(e) => setB(e.target.value)}>{scans.map(option)}</select></label>
        </div>
        {a === b ? <p className="hint">{t('scan.pickTwo')}</p> : <>
          <div className="cmp-grid">
            {group(t('scan.cmpNew'), result.added, 'new')}
            {group(t('scan.cmpOpen'), result.open, 'open')}
            {group(t('scan.cmpBack'), result.back, 'back')}
            {group(t('scan.cmpFixed'), result.fixed, 'fixed')}
            {group(t('scan.cmpNotAgain'), result.notAgain, 'gone')}
          </div>
          <div className="cmp-grid two">
            <div className="cmp-group">
              <h3>{t('scan.cmpAssets')}<span className="panel-n">{windows ? appeared.length : '…'}</span></h3>
              {windows && appeared.length === 0 ? <p className="hint">{t('scan.cmpNone')}</p> : (
                <ul>{appeared.slice(0, 40).map((x) => <li key={x.key}><Icon name="server" size={12} /><span>{x.url ?? (x.port ? `${x.host}:${x.port}` : x.host)}</span></li>)}</ul>
              )}
            </div>
            <div className="cmp-group">
              <h3>{t('scan.cmpCoverage')}</h3>
              {[earlier, later].map((s) => {
                const checks = checksIn(s);
                return (
                  <p key={keyOf(s)} className="cmp-cover">
                    <b>{new Date(s.updated * 1000).toLocaleDateString()}</b>{' '}
                    {checks.length ? checks.map(([c, n]) => `${c} (${n})`).join(', ') : t('scan.cmpNoChecks')}
                  </p>
                );
              })}
            </div>
          </div>
        </>}
      </div>
    </section>
  );
}
