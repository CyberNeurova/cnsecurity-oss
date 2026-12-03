import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { api } from '../api/client';
import type { Finding } from '../api/types';
import { isInfo, isProven, SEVERITIES, severityOf, targetLabel } from '../lib/format';
import { t } from '../lib/i18n';
import { go, paths } from '../lib/routes';
import { Icon, type IconName } from './Icon';
import { Markdown } from './Markdown';
import { FindingPath } from './FindingPath';
import { SevMark } from './SevMark';
import { SkeletonLines } from './Skeleton';

/** The calls a person makes, their key, and how they read. */
const CALLS: ReadonlyArray<{ status: string; key: string; icon: IconName; label: () => string }> = [
  { status: 'confirmed', key: 'c', icon: 'ok', label: () => t('triage.confirm') },
  { status: 'false_positive', key: 'f', icon: 'bad', label: () => t('triage.falsePositive') },
  { status: 'accepted_risk', key: 'a', icon: 'shield', label: () => t('triage.acceptRisk') },
  { status: 'duplicate', key: 'd', icon: 'copy', label: () => t('triage.duplicate') },
];

/** A finding is waiting for review until a person makes a call on it. */
const waitingReview = (f: Finding) => !isInfo(f) && (!f.status || f.status === 'new');
const rank = (f: Finding) => SEVERITIES.indexOf(severityOf(f.severity)) * 2 + (isProven(f) ? 0 : 1);
const keyOf = (f: Finding) => `${f.project ?? ''}/${f.id ?? ''}`;

/** Every unreviewed finding in the workspace, most severe first. Keyboard first. */
export function TriagePage({ onChanged }: { onChanged: () => void }) {
  const [all, setAll] = useState<Finding[] | null>(null);
  const [error, setError] = useState('');
  const [at, setAt] = useState(0);
  const [undo, setUndo] = useState<{ f: Finding; status: string }[]>([]);
  const [keysOpen, setKeysOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const listRef = useRef<HTMLOListElement>(null);

  useEffect(() => { api.allFindings().then(setAll, (e) => { setAll([]); setError((e as Error).message); }); }, []);

  const queue = useMemo(() => (all ?? []).filter(waitingReview).sort((a, b) => rank(a) - rank(b)), [all]);
  const counted = (all ?? []).filter((f) => !isInfo(f));
  const reviewed = counted.length - queue.length;
  const current = queue[Math.min(at, queue.length - 1)];

  // Keep the selection in view as it moves.
  useEffect(() => { listRef.current?.querySelector('[aria-current="true"]')?.scrollIntoView({ block: 'nearest' }); }, [at, queue.length]);

  const setStatus = (f: Finding, status: string) =>
    setAll((list) => (list ?? []).map((x) => (keyOf(x) === keyOf(f) ? { ...x, status } : x)));

  const decide = useCallback(async (status: string) => {
    if (!current?.project || !current.id || busy) return;
    const f = current;
    setBusy(true);
    setError('');
    setStatus(f, status);
    try {
      await api.setFindingStatus(f.project!, f.id!, status);
      setUndo((u) => [...u, { f, status: 'new' }].slice(-50));
      onChanged();
    } catch (e) {
      setStatus(f, 'new');
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }, [current, busy, onChanged]);

  const undoLast = useCallback(async () => {
    const last = undo[undo.length - 1];
    if (!last || busy) return;
    setBusy(true);
    try {
      await api.setFindingStatus(last.f.project!, last.f.id!, last.status);
      setUndo((u) => u.slice(0, -1));
      setStatus(last.f, last.status);
      // Back on the finding just brought back.
      const back = (all ?? []).map((x) => (keyOf(x) === keyOf(last.f) ? { ...x, status: last.status } : x)).filter(waitingReview).sort((a, b) => rank(a) - rank(b));
      setAt(Math.max(0, back.findIndex((x) => keyOf(x) === keyOf(last.f))));
      onChanged();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }, [undo, busy, all, onChanged]);

  const open = useCallback(() => {
    if (!current?.project) return;
    go(current.session ? paths.session(current.project, current.session, 'findings') : paths.projectTab(current.project, 'findings'));
  }, [current]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const el = e.target as HTMLElement | null;
      if (e.metaKey || e.ctrlKey || e.altKey || (el && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName)))) return;
      const k = e.key;
      if (k === 'j' || k === 'ArrowDown') setAt((i) => Math.min(i + 1, Math.max(0, queue.length - 1)));
      else if (k === 'k' || k === 'ArrowUp') setAt((i) => Math.max(0, i - 1));
      else if (k === 'u') undoLast();
      else if (k === 'o' || k === 'Enter') open();
      else if (k === '?') setKeysOpen((v) => !v);
      else if (k === 'Escape') setKeysOpen(false);
      else {
        const call = CALLS.find((c) => c.key === k);
        if (!call) return;
        decide(call.status);
      }
      e.preventDefault();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [queue.length, decide, undoLast, open]);

  return (
    <div className="page triage-page fit">
      <header className="page-head">
        <div>
          <h1>{t('triage.title')}</h1>
          <p className="page-lede">{t('triage.lede')} <kbd className="kbd">?</kbd></p>
        </div>
        <div className="page-actions triage-actions">
          <span className="triage-progress" title={t('triage.progressTitle')}>
            {t('triage.progress', { done: reviewed, total: counted.length })}
            <span className="triage-bar"><i style={{ width: `${counted.length ? (reviewed / counted.length) * 100 : 0}%` }} /></span>
          </span>
          <button type="button" className="btn outline small" aria-expanded={keysOpen} onClick={() => setKeysOpen((v) => !v)}>
            <Icon name="listcheck" size={13} />{t('triage.keys')}
          </button>
          <button type="button" className="btn outline small" disabled={undo.length === 0 || busy} onClick={undoLast}>
            <Icon name="back" size={13} />{t('triage.undo')}
          </button>
        </div>
      </header>

      {keysOpen && (
        <div className="panel triage-keys" role="dialog" aria-label={t('triage.keys')}>
          <dl>
            <dt><kbd className="kbd">j</kbd> <kbd className="kbd">k</kbd></dt><dd>{t('triage.keyMove')}</dd>
            {CALLS.map((c) => <Fragment key={c.key}><dt><kbd className="kbd">{c.key}</kbd></dt><dd>{c.label()}</dd></Fragment>)}
            <dt><kbd className="kbd">u</kbd></dt><dd>{t('triage.undo')}</dd>
            <dt><kbd className="kbd">o</kbd></dt><dd>{t('triage.keyOpen')}</dd>
            <dt><kbd className="kbd">?</kbd></dt><dd>{t('triage.keyHelp')}</dd>
          </dl>
        </div>
      )}
      {error && <div className="notice" role="alert">{error}</div>}

      {all === null ? <SkeletonLines rows={8} label={t('projects.loading')} />
        : queue.length === 0 ? (
          <div className="panel triage-done">
            <Icon name="ok" size={22} />
            <strong>{t('triage.doneTitle')}</strong>
            <p>{counted.length ? t('triage.doneBody', { n: counted.length }) : t('triage.noneYet')}</p>
            <a className="btn outline small" href={paths.findings()}>{t('nav.findings')}</a>
          </div>
        ) : (
          <div className="triage fit-body">
            <ol className="panel triage-list" ref={listRef} aria-label={t('triage.queue')}>
              {queue.map((f, i) => (
                <li key={keyOf(f)}>
                  <button type="button" className="triage-item" aria-current={i === at ? 'true' : undefined} onClick={() => setAt(i)}>
                    <SevMark severity={f.severity} />
                    <span className="row-text">
                      <span className="row-title">{f.title || t('triage.untitled')}</span>
                      <small>{[f.id, f.project].filter(Boolean).join(' · ')}</small>
                    </span>
                    {!isProven(f) && <span className="chip sm" title={f.proof?.reason}>{t('triage.notProven')}</span>}
                  </button>
                </li>
              ))}
            </ol>
            {current && <Detail f={current} busy={busy} onDecide={decide} onOpen={open} />}
          </div>
        )}
    </div>
  );
}

function Detail({ f, busy, onDecide, onOpen }: { f: Finding; busy: boolean; onDecide: (status: string) => void; onOpen: () => void }) {
  const sev = severityOf(f.severity);
  const section = (label: string, body?: string, code = false) => body?.trim() ? (
    <section className="triage-sec">
      <h3>{label}</h3>
      {code ? <pre className="block">{body.trim()}</pre> : <Markdown source={body.trim()} />}
    </section>
  ) : null;
  return (
    <article className="panel triage-detail" aria-live="polite">
      <header className="triage-meta">
        <span className={'sev-label ' + sev}><SevMark severity={sev} />{t(`findings.sev.${sev}` as Parameters<typeof t>[0])}</span>
        {f.id && <span>{f.id}</span>}
        {f.category && <span>{f.category}</span>}
        <span className={isProven(f) ? 'ok' : 'muted'}>{isProven(f) ? t('triage.proven') : t('triage.notProven')}</span>
        <button type="button" className="link-btn triage-open" onClick={onOpen}>{t('triage.open')}<Icon name="external" size={12} /></button>
      </header>
      <h2 className="triage-title">{f.title || t('triage.untitled')}</h2>
      <p className="triage-where">
        {f.project}{f.scan ? ` · ${f.scan}` : ''}{f.target ? ` · ${targetLabel(f.target)}` : ''}
      </p>
      {!isProven(f) && f.proof?.reason && <p className="notice">{f.proof.reason}</p>}
      {section(t('triage.what'), f.description)}
      {f.path && f.path.length > 0 && f.project && (
        <section className="triage-sec"><h3>{t('path.title')}</h3><FindingPath project={f.project} path={f.path} /></section>
      )}
      {section(t('triage.proof'), f.poc, true)}
      {section(t('triage.evidence'), f.evidence, true)}
      {section(t('triage.impact'), f.business_impact)}
      {section(t('triage.fix'), f.remediation)}
      <footer className="triage-calls">
        {CALLS.map((c) => (
          <button key={c.status} type="button" className={'btn small' + (c.status === 'confirmed' ? '' : ' outline')} disabled={busy} onClick={() => onDecide(c.status)}>
            <Icon name={c.icon} size={13} />{c.label()}<kbd className="kbd">{c.key}</kbd>
          </button>
        ))}
      </footer>
    </article>
  );
}
