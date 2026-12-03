import { useEffect, useState } from 'react';
import { api } from '../api/client';
import type { DiagRecord, DiagSummary, SelfTest } from '../api/types';
import { duration } from '../lib/format';
import { Icon } from './Icon';
import { Picker } from './Picker';
import { SkeletonLines } from './Skeleton';
import { locale, t } from '../lib/i18n';

const AREAS = ['run', 'model', 'tool', 'scope', 'approval', 'policy', 'sandbox', 'browser', 'api', 'ui', 'server'];
const areaLabel = (a: string): string => ({
  run: t('settings.diagAreaRun'), model: t('settings.diagAreaModel'), tool: t('settings.diagAreaTool'), scope: t('settings.diagAreaScope'),
  approval: t('settings.diagAreaApproval'), policy: t('settings.diagAreaPolicy'), sandbox: t('settings.diagAreaSandbox'),
  browser: t('settings.diagAreaBrowser'), api: 'API', ui: t('settings.diagAreaUi'), server: t('settings.diagAreaServer'),
} as Record<string, string>)[a] ?? a;

function when(ts: number): string {
  const d = new Date(ts * 1000);
  const today = new Date();
  const time = d.toLocaleTimeString(locale(), { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  return d.toDateString() === today.toDateString() ? time : `${d.toLocaleDateString(locale(), { month: 'short', day: 'numeric' })} ${time}`;
}

function ms(n: number | null | undefined): string {
  if (n == null) return '—';
  return n < 1000 ? `${n} ms` : duration(n) || `${(n / 1000).toFixed(1)}s`;
}

/** One record as a row that opens to its details. */
export function RecordRow({ r }: { r: DiagRecord }) {
  const [open, setOpen] = useState(false);
  return (
    <div className={'dg-rec ' + r.level + (open ? ' open' : '')}>
      <button type="button" className="dg-rec-row" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
        <span className={'dg-dot ' + r.level} aria-label={r.level} />
        <span className="dg-when">{when(r.ts)}</span>
        <span className="dg-what">{areaLabel(r.area)} · {r.event.replace(/_/g, ' ')}</span>
        <span className="dg-msg">{r.msg}</span>
        {r.ms != null && <span className="dg-ms">{ms(r.ms)}</span>}
      </button>
      {open && (
        <dl className="kv dg-detail">
          {r.msg && <><dt>{t('settings.diagMessage')}</dt><dd>{r.msg}</dd></>}
          {r.project && <><dt>{t('settings.diagProject')}</dt><dd>{r.project}</dd></>}
          {r.run && <><dt>{t('settings.diagRun')}</dt><dd>{r.run}</dd></>}
          {r.ms != null && <><dt>{t('settings.diagTook')}</dt><dd>{ms(r.ms)}</dd></>}
          {r.data && Object.entries(r.data).filter(([, v]) => v != null && v !== '').map(([k, v]) => (
            <div key={k} style={{ display: 'contents' }}><dt>{k}</dt><dd>{typeof v === 'string' ? v : JSON.stringify(v)}</dd></div>
          ))}
        </dl>
      )}
    </div>
  );
}

function Tile({ label, value, sub, tone }: { label: string; value: string; sub?: string; tone?: 'bad' | 'warn' | 'ok' }) {
  return (
    <div className={'dg-tile' + (tone ? ' ' + tone : '')}>
      <span className="k">{label}</span>
      <b>{value}</b>
      {sub && <span className="hint">{sub}</span>}
    </div>
  );
}

/** How the platform has been behaving, and the records behind it. */
/** The server's sandbox isolation self-test (run at startup; none locally). */
function Isolation() {
  const [r, setR] = useState<SelfTest | null>(null);
  useEffect(() => { api.selftest().then(setR, () => {}); }, []);
  if (!r || r.local) return null;
  const rep = r.report;
  if (!rep) return <div className="notice">{t('settings.diagIsoPending')}</div>;
  const bad = rep.checks.filter((c) => c.state !== 'pass');
  return (
    <div className={'dg-iso ' + (rep.error || !rep.ok ? 'bad' : bad.length ? 'warn' : 'ok')}>
      <b>{rep.error ? t('settings.diagIsoError') : !rep.ok ? t('settings.diagIsoFail') : bad.length ? t('settings.diagIsoNotes') : t('settings.diagIsoOk')}</b>
      {rep.error && <p className="hint">{rep.error}</p>}
      <ul>
        {rep.checks.map((c) => (
          <li key={c.id} className={'pr-' + (c.state === 'pass' ? 'ok' : c.state)}>
            <Icon name={c.state === 'pass' ? 'ok' : c.state === 'fail' ? 'bad' : 'info'} size={12} /><span>{c.text}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function Diagnostics() {
  const [days, setDays] = useState(7);
  const [summary, setSummary] = useState<DiagSummary | null>(null);
  const [records, setRecords] = useState<DiagRecord[] | null>(null);
  const [level, setLevel] = useState<'' | 'warn' | 'error'>('warn');
  const [area, setArea] = useState('');
  const [query, setQuery] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    setSummary(null);
    api.diagSummary(days).then(setSummary, (e) => setError((e as Error).message));
  }, [days]);

  useEffect(() => {
    let stale = false;
    setRecords(null);
    const t = window.setTimeout(() => {
      api.diagRecords({ days, level, area, q: query, limit: 300 })
        .then((r) => { if (!stale) setRecords(r); }, (e) => { if (!stale) setError((e as Error).message); });
    }, query ? 250 : 0);
    return () => { stale = true; window.clearTimeout(t); };
  }, [days, level, area, query]);

  const s = summary;
  const outcomes = s ? Object.entries(s.runs.outcomes).map(([k, n]) => `${n} ${k}`).join(' · ') : '';
  const refusals = s ? Object.values(s.refusals).reduce((a, b) => a + b, 0) : 0;

  return (
    <div className="set-section dg">
      <div className="dg-head">
        <div>
          <h3>{t('settings.diagTitle')}</h3>
          <p className="hint">{t('settings.diagLede')}</p>
        </div>
        <Picker name={t('settings.diagPeriod')} icon="clock" value={days} align="end" onChange={setDays}
                options={[{ value: 1, label: t('settings.diagLastDay') }, { value: 7, label: t('settings.diagLastDays', { n: 7 }) }, { value: 14, label: t('settings.diagLastDays', { n: 14 }) }]} />
      </div>
      <Isolation />
      {error && <div className="notice">{error}</div>}
      {!s && !error && <SkeletonLines rows={3} label={t('settings.diagLoadingSummary')} />}
      {s && (
        <div className="dg-tiles">
          <Tile label={t('settings.diagRunsEnded')} value={String(s.runs.ended)}
                sub={s.runs.success_rate != null ? t('settings.diagFinishedPct', { pct: Math.round(s.runs.success_rate * 100), outcomes }) : t('settings.diagNoneYet')}
                tone={s.runs.success_rate != null && s.runs.success_rate < 0.5 ? 'warn' : undefined} />
          <Tile label={t('settings.diagModelCalls')} value={String(s.model.calls)}
                sub={t('settings.diagMedian', { median: ms(s.model.median_ms), p95: ms(s.model.p95_ms) })} />
          <Tile label={t('settings.diagModelTrouble')} value={String(s.model.errors + s.model.slow_or_retried)}
                sub={t('settings.diagFailedSlow', { failed: s.model.errors, slow: s.model.slow_or_retried })} tone={s.model.errors ? 'bad' : s.model.slow_or_retried ? 'warn' : undefined} />
          <Tile label={t('settings.diagStepsFailed')} value={String(s.tools.failures.reduce((a, f) => a + f.count, 0))}
                sub={s.tools.failures.slice(0, 3).map((f) => `${f.tool} ×${f.count}`).join(' · ') || t('settings.diagOfSteps', { n: s.tools.calls })} />
          <Tile label={t('settings.diagRefused')} value={String(refusals)}
                sub={Object.entries(s.refusals).map(([k, n]) => `${areaLabel(k)} ${n}`).join(' · ') || t('settings.diagRefusedNone')} />
          <Tile label={t('settings.diagAppErrors')} value={String(s.api_errors + s.page_errors + s.panics)}
                sub={t('settings.diagAppSub', { server: s.api_errors, page: s.page_errors, crashes: s.panics })} tone={s.panics || s.api_errors ? 'bad' : undefined} />
        </div>
      )}

      <div className="dg-bar">
        <div className="filters" role="group" aria-label={t('settings.diagLevel')}>
          {([['', t('settings.diagAll')], ['warn', t('settings.diagProblems')], ['error', t('settings.diagErrors')]] as const).map(([v, label]) => (
            <button key={v} type="button" className="filter" aria-pressed={level === v} onClick={() => setLevel(v)}>{label}</button>
          ))}
        </div>
        <Picker name={t('settings.diagArea')} value={area} onChange={setArea}
                options={[{ value: '', label: t('settings.diagEveryArea') }, ...AREAS.map((a) => ({ value: a, label: areaLabel(a) }))]} />
        <input type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder={t('settings.diagSearch')} aria-label={t('settings.diagSearch')} />
      </div>
      <div className="dg-list">
        {records === null && <SkeletonLines rows={6} label={t('settings.diagLoadingRecords')} />}
        {records?.length === 0 && (
          <div className="empty"><Icon name="ok" size={20} /><strong>{t('settings.diagNothing')}</strong>{t('settings.diagNoMatch')}</div>
        )}
        {records?.map((r, i) => <RecordRow key={`${r.ts}-${i}`} r={r} />)}
      </div>
    </div>
  );
}
