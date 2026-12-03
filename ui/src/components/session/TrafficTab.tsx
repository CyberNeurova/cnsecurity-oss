import React, { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { api } from '../../api/client';
import type { Exchange, Header, TrafficRow } from '../../api/types';
import { bytes } from '../../lib/format';
import { describeRequest, joinItems, type ViewData } from '../../lib/viewdata';
import { t } from '../../lib/i18n';
import { Icon } from '../Icon';
import { SkeletonLines } from '../Skeleton';
import { CodeView, DiffView } from '../viewers';

/** Puts a node where a translated string has its {link}/{links} placeholder. */
const NODE = '\u0001';
function withNode(text: string, node: ReactNode) {
  const [a, b = ''] = text.split(NODE);
  return <>{a}{node}{b}</>;
}

/** How often a running run's traffic is asked for. */
const POLL_MS = 2000;

type Show = 'all' | 'api' | 'doc' | 'tools' | 'replays' | 'errors';

/** DevTools resource kinds: anything else came from a program in the sandbox
 *  (curl, sqlmap, nuclei…) through its recording proxy. */
const BROWSER_KINDS = new Set(['document', 'stylesheet', 'image', 'media', 'font', 'script', 'texttrack', 'xhr', 'fetch',
  'prefetch', 'eventsource', 'websocket', 'manifest', 'signedexchange', 'ping', 'cspviolationreport', 'preflight', 'other', '']);
const fromTool = (r: TrafficRow) => !BROWSER_KINDS.has(r.kind.toLowerCase());
type Pane = 'request' | 'response' | 'compare';

function hostPath(url: string): { host: string; path: string } {
  try { const u = new URL(url); return { host: u.host, path: u.pathname + u.search }; } catch { return { host: '', path: url }; }
}

function typeOf(r: TrafficRow): string {
  const k = r.kind.toLowerCase();
  if (k === 'xhr' || k === 'fetch') return k === 'xhr' ? 'XHR' : 'Fetch';
  if (k === 'document') return t('session2.typeDocument');
  if (k === 'script') return t('session2.typeScript');
  if (k === 'stylesheet') return t('session2.typeStyle');
  if (k === 'image') return t('session2.typeImage');
  if (k === 'font') return t('session2.typeFont');
  return r.kind || (r.mime.split('/').pop() ?? '');
}

function statusClass(r: TrafficRow): string {
  if (r.failed) return 'bad';
  if (r.status == null) return 'wait';
  if (r.status >= 500) return 'bad';
  if (r.status >= 400) return 'warn';
  if (r.status >= 300) return 'muted';
  return 'ok';
}

/** `live`: the run is still going, so a missing response may yet come. */
function statusText(r: TrafficRow, live = true): string {
  if (r.failed) return t('session2.failed');
  if (r.status != null) return String(r.status);
  return live ? '…' : '—';
}

function pretty(text: string | null | undefined): string | null {
  if (text == null) return null;
  try { return JSON.stringify(JSON.parse(text), null, 2); } catch { return text; }
}

function isJson(text: string | null | undefined): boolean {
  if (!text) return false;
  try { JSON.parse(text); return true; } catch { return false; }
}

/** The request as a curl command, to try by hand. */
function asCurl(x: Exchange): string {
  const q = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;
  const parts = [`curl -i -X ${x.method} ${q(x.url)}`];
  for (const h of x.requestHeaders) if (!h.name.startsWith(':')) parts.push(`-H ${q(`${h.name}: ${h.value}`)}`);
  if (x.requestBody) parts.push(`--data-raw ${q(x.requestBody)}`);
  return parts.join(' \\\n  ');
}

function Headers({ list }: { list: Header[] }) {
  if (!list.length) return <p className="hint">{t('session2.noneRecorded')}</p>;
  return (
    <dl className="kv tr-headers">
      {list.map((h, i) => <div key={i} style={{ display: 'contents' }}><dt>{h.name}</dt><dd>{h.value}</dd></div>)}
    </dl>
  );
}

function Body({ text, mime, empty }: { text: string | null; mime: string; empty: string }) {
  if (text == null) return <p className="hint">{empty}</p>;
  if (!text) return <p className="hint">{t('session2.empty')}</p>;
  const json = isJson(text);
  return <CodeView text={json ? pretty(text)! : text} lang={json || /javascript|css/.test(mime) ? 'c' : 'plain'} wrap />;
}

/** What differs between two header lists, by name (any case). */
function headerChanges(before: Header[], after: Header[]) {
  const map = (l: Header[]) => new Map(l.filter((h) => !h.name.startsWith(':')).map((h) => [h.name.toLowerCase(), h]));
  const a = map(before);
  const b = map(after);
  const out: Array<{ name: string; kind: 'added' | 'removed' | 'changed'; before?: string; after?: string }> = [];
  for (const [k, h] of b) {
    const old = a.get(k);
    if (!old) out.push({ name: h.name, kind: 'added', after: h.value });
    else if (old.value !== h.value) out.push({ name: h.name, kind: 'changed', before: old.value, after: h.value });
  }
  for (const [k, h] of a) if (!b.has(k)) out.push({ name: h.name, kind: 'removed', before: h.value });
  return out;
}

function Compare({ original, replay }: { original: Exchange; replay: Exchange }) {
  const len = (x: Exchange) => (x.responseBody != null ? x.responseBody.length : null);
  const rows: Array<[string, string, string]> = [
    ['Method', original.method, replay.method],
    [t('session2.rowAddress'), original.url, replay.url],
    [t('session2.rowStatus'), statusText(original), statusText(replay)],
    [t('session2.rowLength'), len(original)?.toLocaleString() ?? '—', len(replay)?.toLocaleString() ?? '—'],
    [t('session2.rowTime'), original.ms != null ? `${original.ms} ms` : '—', replay.ms != null ? `${replay.ms} ms` : '—'],
  ];
  const changes = headerChanges(original.requestHeaders, replay.requestHeaders);
  const reqBefore = pretty(original.requestBody) ?? '';
  const reqAfter = pretty(replay.requestBody) ?? '';
  const resBefore = pretty(original.responseBody);
  const resAfter = pretty(replay.responseBody);
  const jsonish = isJson(original.responseBody) || isJson(replay.responseBody);
  return (
    <div className="tr-compare">
      <table className="tr-sum">
        <thead><tr><th /><th>{t('session2.originalN', { n: original.n })}</th><th>{t('session2.sentAgainN', { n: replay.n })}</th></tr></thead>
        <tbody>
          {rows.map(([k, a, b]) => (
            <tr key={k} className={a !== b ? 'diff' : undefined}><th>{k}</th><td>{a}</td><td>{b}</td></tr>
          ))}
        </tbody>
      </table>
      <p className="sec-label">{t('session2.requestHeadersChanged')}</p>
      {changes.length === 0 ? <p className="hint">{t('session2.none')}</p> : (
        <ul className="tr-hchanges">
          {changes.map((c, i) => (
            <li key={i} className={c.kind}>
              <span className="tag">{c.kind === 'added' ? t('session2.changeAdded') : c.kind === 'removed' ? t('session2.changeRemoved') : t('session2.changeChanged')}</span><b>{c.name}</b>
              {c.kind !== 'added' && <span className="old">{c.before}</span>}
              {c.kind !== 'removed' && <span className="new">{c.after}</span>}
            </li>
          ))}
        </ul>
      )}
      {(reqBefore || reqAfter) && (
        <>
          <p className="sec-label">{t('session2.requestBody')}</p>
          {reqBefore === reqAfter ? <p className="hint">{t('session2.theSame')}</p> : <DiffView before={reqBefore} after={reqAfter} path="body.json" />}
        </>
      )}
      <p className="sec-label">{t('session2.responseBody')}</p>
      {resBefore == null || resAfter == null
        ? <p className="hint">{resBefore == null && resAfter == null ? t('session2.neitherBodyKept') : t('session2.oneBodyKept')}</p>
        : resBefore === resAfter ? <p className="hint">{t('session2.theSame')}</p>
        : <DiffView before={resBefore} after={resAfter} path={jsonish ? 'body.json' : 'body.txt'} />}
    </div>
  );
}

const SPLIT_KEY = 'cn.trafficSplit';
/** The list's share of the tab when a request is open: dragged by the person, remembered. */
function useSplit(): [number, (v: number) => void] {
  const clamp = (v: number) => Math.min(0.8, Math.max(0.15, v));
  const [v, setV] = useState(() => {
    try { const n = Number(localStorage.getItem(SPLIT_KEY)); return n ? clamp(n) : 0.45; } catch { return 0.45; }
  });
  const set = (n: number) => {
    const c = clamp(n);
    setV(c);
    try { localStorage.setItem(SPLIT_KEY, String(c)); } catch { /* private mode */ }
  };
  return [v, set];
}

/** Whether `el` is at least `min` pixels wide, kept up to date. */
function useWide(el: React.RefObject<HTMLElement | null>, min: number): boolean {
  const [wide, setWide] = useState(false);
  useEffect(() => {
    const node = el.current;
    if (!node || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(([e]) => setWide(e.contentRect.width >= min));
    ro.observe(node);
    return () => ro.disconnect();
  }, [el, min]);
  return wide;
}

/**
 * Everything the run's browser and sandbox programs sent and got back, like a browser's Network
 * panel: a table of requests and, for the one picked, both sides in full. A
 * request the agent sent again with changes is marked, and compared with the
 * one it came from.
 */
export function TrafficTab({ project, run, running, focus, onView }: {
  project: string;
  run: string | null;
  running: boolean;
  /** A request to open, asked for from elsewhere (a finding). */
  focus?: { n: number; nonce: number } | null;
  /** The requests on screen, for questions about them. */
  onView?: (view: ViewData | null) => void;
}) {
  const [rows, setRows] = useState<TrafficRow[] | null>(null);
  const [live, setLive] = useState(false);
  const [error, setError] = useState('');
  const [query, setQuery] = useState('');
  const [show, setShow] = useState<Show>('all');
  const [picked, setPicked] = useState<number | null>(null);
  const [pane, setPane] = useState<Pane>('request');
  const [compareWith, setCompareWith] = useState<number | null>(null);
  const [cache, setCache] = useState<Record<number, Exchange>>({});
  const [copied, setCopied] = useState(false);
  const handled = useRef<number | null>(null);
  // The list and the open request share the tab: side by side when it is
  // wide, stacked when narrow; the line between them drags, and the request
  // can take the whole tab.
  const root = useRef<HTMLDivElement>(null);
  const wide = useWide(root, 860);
  const [split, setSplit] = useSplit();
  const [full, setFull] = useState(false);
  const dragging = useRef(false);
  const dragTo = (e: React.PointerEvent) => {
    const box = root.current?.getBoundingClientRect();
    if (!dragging.current || !box) return;
    setSplit(wide ? (e.clientX - box.left) / box.width : (e.clientY - box.top - 44) / Math.max(1, box.height - 44));
  };

  useEffect(() => { setRows(null); setPicked(null); setCache({}); setError(''); }, [run]);

  useEffect(() => {
    if (!run) return;
    let stop = false;
    let timer = 0;
    const tick = async () => {
      try {
        const tr = await api.traffic(project, run);
        if (stop) return;
        setRows(tr.rows);
        setLive(tr.live);
        setError('');
        if (tr.live || running) timer = window.setTimeout(tick, POLL_MS);
      } catch (e) {
        if (!stop) setError((e as Error).message);
      }
    };
    tick();
    return () => { stop = true; window.clearTimeout(timer); };
  }, [project, run, running]);

  const byN = useMemo(() => new Map((rows ?? []).map((r) => [r.n, r])), [rows]);
  const replaysOf = useMemo(() => {
    const m = new Map<number, number[]>();
    for (const r of rows ?? []) if (r.replayOf != null) m.set(r.replayOf, [...(m.get(r.replayOf) ?? []), r.n]);
    return m;
  }, [rows]);

  // Load what the detail needs: the picked request, and the one it is compared with.
  const row = picked != null ? byN.get(picked) : undefined;
  const partner = row ? (row.replayOf ?? compareWith ?? replaysOf.get(row.n)?.at(-1) ?? null) : null;
  useEffect(() => {
    if (!run) return;
    for (const n of [picked, partner]) {
      if (n == null) continue;
      const r = byN.get(n);
      const have = cache[n];
      // Ask again once a pending request has its response.
      if (have && !(have.status == null && r?.status != null) && !(r?.hasBody && have.responseBody == null)) continue;
      api.exchange(project, run, n).then((x) => setCache((c) => ({ ...c, [n]: x })), () => {});
    }
  }, [project, run, picked, partner, byN, cache]);

  useEffect(() => {
    if (!focus || handled.current === focus.nonce) return;
    handled.current = focus.nonce;
    setPicked(focus.n);
    setPane(byN.get(focus.n)?.replayOf != null ? 'compare' : 'response');
  }, [focus, byN]);

  const want = query.trim().toLowerCase();
  const shown = (rows ?? []).filter((r) => {
    if (want && !(r.url.toLowerCase().includes(want) || r.method.toLowerCase() === want || String(r.status) === want)) return false;
    switch (show) {
      case 'api': return /xhr|fetch/i.test(r.kind) || /json|xml|graphql/i.test(r.mime);
      case 'doc': return /document/i.test(r.kind);
      case 'tools': return fromTool(r);
      case 'replays': return r.replayOf != null || replaysOf.has(r.n);
      case 'errors': return Boolean(r.failed) || (r.status ?? 0) >= 400;
      default: return true;
    }
  });
  // What a question asked here is about: the requests the list shows, and the open one.
  const viewKey = `${show}|${want}|${shown.length}|${shown[shown.length - 1]?.n ?? ''}|${picked ?? ''}`;
  useEffect(() => {
    if (!onView) return;
    if (!shown.length) { onView(null); return; }
    const open = picked != null ? cache[picked] : undefined;
    const items = shown.map(describeRequest);
    if (open) items.unshift(`The person has request #${picked} open:\n${JSON.stringify(open).slice(0, 6000)}`);
    onView({ label: `${t('session.tabTraffic')} (${shown.length})`, data: joinItems(items, shown.length) });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [viewKey, picked != null && cache[picked] != null]);
  useEffect(() => () => onView?.(null), [onView]);
  const counts = {
    tools: (rows ?? []).filter(fromTool).length,
    replays: (rows ?? []).filter((r) => r.replayOf != null).length,
    errors: (rows ?? []).filter((r) => r.failed || (r.status ?? 0) >= 400).length,
  };

  const x = picked != null ? cache[picked] : undefined;
  const other = partner != null ? cache[partner] : undefined;
  const comparable = row && (row.replayOf != null || replaysOf.has(row.n));
  const activePane: Pane = pane === 'compare' && !comparable ? 'request' : pane;

  const pick = (n: number) => {
    setPicked(n);
    setCompareWith(null);
    if (pane === 'compare' && !(byN.get(n)?.replayOf != null || replaysOf.has(n))) setPane('request');
  };
  const copyCurl = async () => {
    if (!x) return;
    try { await navigator.clipboard.writeText(asCurl(x)); setCopied(true); window.setTimeout(() => setCopied(false), 1500); } catch { /* refused */ }
  };

  if (!run) return <div className="card empty"><strong>{t('session2.noRunYet')}</strong>{t('session2.noRunYetHint')}</div>;

  const open = picked != null;
  const layout: React.CSSProperties | undefined = !open ? undefined : full
    ? { gridTemplateColumns: 'minmax(0, 1fr)', gridTemplateRows: 'auto minmax(0, 1fr)' }
    : wide
      ? { gridTemplateColumns: `minmax(0, ${split}fr) 8px minmax(0, ${1 - split}fr)`, gridTemplateRows: 'auto minmax(0, 1fr)' }
      : { gridTemplateColumns: 'minmax(0, 1fr)', gridTemplateRows: `auto minmax(90px, ${split}fr) 8px minmax(0, ${1 - split}fr)` };

  return (
    <div ref={root} className={'traffic' + (open ? ' with-detail' : '') + (open && wide && !full ? ' side' : '') + (full ? ' full' : '')} style={layout}>
      <div className="tr-bar">
        <input type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder={t('session2.filterPlaceholder')} aria-label={t('session2.filterRequests')} />
        <div className="filters" role="group" aria-label={t('session2.show')}>
          {([['all', t('session2.filterAll')], ['api', 'API'], ['doc', t('session2.filterPages')], ['tools', counts.tools ? t('session2.filterToolsN', { n: counts.tools }) : t('session2.filterTools')], ['replays', counts.replays ? t('session2.filterSentAgainN', { n: counts.replays }) : t('session2.filterSentAgain')], ['errors', counts.errors ? t('session2.filterErrorsN', { n: counts.errors }) : t('session2.filterErrors')]] as Array<[Show, string]>).map(([k, label]) => (
            <button key={k} type="button" className="filter" aria-pressed={show === k} onClick={() => setShow(k)}>{label}</button>
          ))}
        </div>
        <span className="spacer" />
        {live && <span className="bp-live" title={t('session2.recordingTitle')}><i />{t('session2.live')}</span>}
        <span className="hint">{rows ? (shown.length === rows.length ? t('session2.requestsCount', { n: rows.length }) : t('session2.requestsOf', { shown: shown.length, total: rows.length })) : ''}</span>
      </div>

      <div className={'tr-table' + (open ? ' compact' : '')} role="region" aria-label={t('session2.requests')} hidden={full}>
        {error && <div className="notice">{error}</div>}
        {rows === null && !error && <SkeletonLines rows={6} label={t('session2.loadingTraffic')} />}
        {rows?.length === 0 && (
          <div className="empty"><Icon name="globe" size={22} /><strong>{t('session2.noRequestsYet')}</strong>
            {running ? t('session2.noRequestsRunning') : t('session2.noRequestsDone')}
          </div>
        )}
        {rows && rows.length > 0 && (
          <table>
            <thead><tr><th className="n">#</th><th>Method</th><th>{t('session2.rowStatus')}</th><th>{t('session2.colType')}</th><th>Host</th><th>{t('session2.colPath')}</th><th className="r">{t('session2.colSize')}</th><th className="r">{t('session2.rowTime')}</th></tr></thead>
            <tbody>
              {shown.map((r) => {
                const { host, path } = hostPath(r.url);
                return (
                  <tr key={r.n} aria-selected={picked === r.n} tabIndex={0} onClick={() => pick(r.n)}
                      onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(r.n); } }}>
                    <td className="n">{r.n}</td>
                    <td className="m">{r.method}</td>
                    <td><span className={'st ' + statusClass(r)} title={r.status == null && !r.failed ? (live ? t('session2.waitingResponse') : t('session2.noResponseCache')) : undefined}>{statusText(r, live)}</span></td>
                    <td className="muted">{typeOf(r)}</td>
                    <td className="host" title={host}>{host}</td>
                    <td className="path" title={r.url}>
                      {r.replayOf != null && <span className="again" title={t('session2.sentAgainFromTitle', { n: r.replayOf })}><Icon name="refresh" size={11} />#{r.replayOf}</span>}
                      {path}
                    </td>
                    <td className="r muted">{r.size != null && r.size >= 0 ? bytes(r.size) : ''}</td>
                    <td className="r muted">{r.ms != null ? `${r.ms} ms` : ''}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      {row && !full && (
        <div className={'tr-split ' + (wide ? 'v' : 'h')} role="separator" aria-orientation={wide ? 'vertical' : 'horizontal'}
             aria-label={t('session2.resizeSplit')} title={t('projects.gripHint')} tabIndex={0}
             onPointerDown={(e) => { dragging.current = true; e.currentTarget.setPointerCapture(e.pointerId); }}
             onPointerMove={dragTo}
             onPointerUp={() => { dragging.current = false; }}
             onDoubleClick={() => setSplit(0.45)}
             onKeyDown={(e) => {
               if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') setSplit(split - 0.05);
               else if (e.key === 'ArrowRight' || e.key === 'ArrowDown') setSplit(split + 0.05);
             }} />
      )}
      {row && (
        <section className="tr-detail" aria-label={t('session2.requestN', { n: row.n })}>
          <div className="tr-detail-head">
            <span className={'st ' + statusClass(row)}>{statusText(row, live)}</span>
            <b className="mono">{row.method}</b>
            <span className="mono tr-url" title={row.url}>{row.url}</span>
            <span className="spacer" />
            <button type="button" className="icon-btn sm" onClick={copyCurl} disabled={!x} aria-label={copied ? t('session2.copied') : t('session2.copyCurl')} title={copied ? t('session2.copied') : t('session2.copyCurl')}>
              <Icon name={copied ? 'ok' : 'copy'} size={13} />
            </button>
            <button type="button" className="icon-btn sm" onClick={() => setFull((v) => !v)} aria-pressed={full}
                    aria-label={full ? t('session2.showRequests') : t('session2.widenRequest')} title={full ? t('session2.showRequests') : t('session2.widenRequest')}>
              <Icon name={full ? 'menu' : 'expand'} size={13} />
            </button>
            <button type="button" className="icon-btn sm" onClick={() => { setPicked(null); setFull(false); }} aria-label={t('session2.closeRequest')}><Icon name="close" size={13} /></button>
          </div>
          {(row.replayOf != null || replaysOf.has(row.n)) && (
            <div className="tr-links">
              {row.replayOf != null && (
                <span>{withNode(t('session2.sentAgainFrom', { link: NODE }), <button type="button" className="link-btn" onClick={() => pick(row.replayOf!)}>#{row.replayOf}</button>)}</span>
              )}
              {replaysOf.has(row.n) && (
                <span>{withNode(t('session2.sentAgainAs', { links: NODE }), <>{replaysOf.get(row.n)!.map((n, i) => (
                  <button key={n} type="button" className={'link-btn' + (partner === n ? ' on' : '')} onClick={() => { setCompareWith(n); setPane('compare'); }}>
                    {i > 0 ? ', ' : ''}#{n}
                  </button>
                ))}</>)}</span>
              )}
            </div>
          )}
          <div className="tabs tr-tabs" role="tablist">
            <button type="button" role="tab" className="tab" aria-selected={activePane === 'request'} onClick={() => setPane('request')}>{t('session2.tabRequest')}</button>
            <button type="button" role="tab" className="tab" aria-selected={activePane === 'response'} onClick={() => setPane('response')}>{t('session2.tabResponse')}</button>
            {comparable && <button type="button" role="tab" className="tab" aria-selected={activePane === 'compare'} onClick={() => setPane('compare')}>{t('session2.tabCompare')}</button>}
          </div>
          <div className="tr-body">
            {!x && <SkeletonLines rows={8} label={t('session2.loadingRequest')} />}
            {x && activePane === 'request' && (
              <>
                <dl className="kv">
                  <dt>{t('session2.rowAddress')}</dt><dd>{x.url}</dd>
                  {x.remote && <><dt>{t('session2.server')}</dt><dd>{x.remote}</dd></>}
                  <dt>{t('session2.started')}</dt><dd>{x.started}</dd>
                  {x.edits && Object.keys(x.edits).length > 0 && <><dt>{t('session2.changed')}</dt><dd>{JSON.stringify(x.edits)}</dd></>}
                </dl>
                <p className="sec-label">{t('session2.headers')}</p>
                <Headers list={x.requestHeaders} />
                {(x.requestBody != null || x.method !== 'GET') && (
                  <><p className="sec-label">{t('session2.body')}</p><Body text={x.requestBody} mime="" empty={t('session2.noBody')} /></>
                )}
              </>
            )}
            {x && activePane === 'response' && (
              <>
                <dl className="kv">
                  <dt>{t('session2.rowStatus')}</dt><dd>{x.failed ? t('session2.failedReason', { reason: x.failed }) : x.status != null ? `${x.status} ${x.statusText}` : live ? t('session2.waitingResponse') : t('session2.noResponseRecorded')}</dd>
                  {x.mime && <><dt>{t('session2.colType')}</dt><dd>{x.mime}</dd></>}
                  {x.size != null && x.size >= 0 && <><dt>{t('session2.colSize')}</dt><dd>{bytes(x.size)}</dd></>}
                  {x.ms != null && <><dt>{t('session2.rowTime')}</dt><dd>{x.ms} ms</dd></>}
                </dl>
                <p className="sec-label">{t('session2.headers')}</p>
                <Headers list={x.responseHeaders} />
                <p className="sec-label">{t('session2.body')}</p>
                <Body text={x.responseBody} mime={x.mime} empty={/image|font|octet/.test(x.mime) ? t('session2.notKeptNotText') : t('session2.notKept')} />
              </>
            )}
            {x && activePane === 'compare' && (
              partner == null ? <p className="hint">{t('session2.nothingToCompare')}</p>
                : !other ? <SkeletonLines rows={6} label={t('session2.loadingOtherRequest')} />
                : row.replayOf != null ? <Compare original={other} replay={x} /> : <Compare original={x} replay={other} />
            )}
          </div>
        </section>
      )}
    </div>
  );
}
