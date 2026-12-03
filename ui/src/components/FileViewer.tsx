import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { api } from '../api/client';
import type { FileBody } from '../api/types';
import { bytes } from '../lib/format';
import { describeBinary, imageType, type FileKind, type ViewMode } from '../lib/fileKinds';
import { locale, t } from '../lib/i18n';
import { Icon } from './Icon';
import { Markdown } from './Markdown';
import { CodeView, HexView, type LineIssue } from './viewers';

/** One workspace file, shown the way its kind reads best. */
export function FileViewer({ project, body, kind, mode, wrap, marks, issues, selected, onLine }: {
  project: string;
  body: FileBody;
  kind: FileKind;
  mode: ViewMode;
  wrap: boolean;
  marks?: Map<number, ReactNode>;
  issues?: Map<number, LineIssue[]>;
  selected?: number | null;
  onLine?: (line: number) => void;
}) {
  const source = <CodeView text={body.content} path={body.path} marks={marks} issues={issues} selected={selected} onLine={onLine} wrap={wrap} />;
  if (kind === 'image') return <BytesView project={project} path={body.path} type={imageType(body.path)!} size={body.size} />;
  if (kind === 'pdf') return <BytesView project={project} path={body.path} type="application/pdf" size={body.size} />;
  if (kind === 'binary') {
    return mode === 'hex'
      ? <><HexView hex={body.head_hex ?? ''} /><p className="hint">{t('session2.first2kb')}</p></>
      : <BinarySummary project={project} body={body} />;
  }
  if (mode === 'source') return source;
  switch (kind) {
    case 'markdown': return <div className="doc-view"><Markdown source={body.content} /></div>;
    case 'svg': return <SvgPreview content={body.content} />;
    case 'html': return <HtmlPreview content={body.content} />;
    case 'har': return <HarView content={body.content} wrap={wrap} fallback={source} />;
    case 'json': return <JsonFormatted content={body.content} wrap={wrap} fallback={source} />;
    case 'jsonl': return <JsonlRecords content={body.content} wrap={wrap} />;
    case 'csv': return <CsvTable content={body.content} tab={body.path.toLowerCase().endsWith('.tsv')} />;
    default: return source;
  }
}

/** Saves a workspace file through the browser's download. */
export async function downloadFile(project: string, path: string) {
  const blob = await api.fileBytes(project, path);
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = path.split('/').pop() || 'file';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

/** An image or PDF: the bytes are fetched as an opaque download and given the type we choose. */
function BytesView({ project, path, type, size }: { project: string; path: string; type: string; size: number }) {
  const [url, setUrl] = useState<string | null>(null);
  const [error, setError] = useState('');
  const [actual, setActual] = useState(false);
  const [dims, setDims] = useState<{ w: number; h: number } | null>(null);
  useEffect(() => {
    let made: string | null = null;
    let live = true;
    setUrl(null); setError(''); setDims(null);
    api.fileBytes(project, path)
      .then((blob) => {
        if (!live) return;
        made = URL.createObjectURL(new Blob([blob], { type }));
        setUrl(made);
      })
      .catch((e) => live && setError((e as Error).message));
    return () => { live = false; if (made) URL.revokeObjectURL(made); };
  }, [project, path, type]);
  if (error) return <div className="notice">{error}</div>;
  if (!url) return <div className="sk-block" role="status" aria-label={t('session2.openingFile')}><span className="sk sk-fill" /></div>;
  if (type === 'application/pdf') return <iframe className="pdf-view" src={url} title={path} />;
  return (
    <div className="image-view">
      <div className="image-bar">
        <span className="hint">{dims ? `${dims.w} × ${dims.h} px · ` : ''}{bytes(size)}</span>
        <span className="spacer" />
        <div className="seg sm" role="group" aria-label={t('session2.imageSize')}>
          <button type="button" aria-pressed={!actual} onClick={() => setActual(false)}>{t('session2.fit')}</button>
          <button type="button" aria-pressed={actual} onClick={() => setActual(true)}>{t('session2.actualSize')}</button>
        </div>
      </div>
      <div className={'image-stage' + (actual ? ' actual' : '')}>
        <img src={url} alt={path} onLoad={(e) => setDims({ w: e.currentTarget.naturalWidth, h: e.currentTarget.naturalHeight })} />
      </div>
    </div>
  );
}

/** An SVG drawn as an image: scripts inside it never run there. */
function SvgPreview({ content }: { content: string }) {
  const src = useMemo(() => 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(content), [content]);
  return <div className="image-view"><div className="image-stage"><img src={src} alt={t('session2.svgPreview')} /></div></div>;
}

// A saved page may come from a target: no scripts, no network, its own origin.
const PAGE_POLICY = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:">`;

function HtmlPreview({ content }: { content: string }) {
  return (
    <div className="html-view">
      <p className="hint">{t('session2.htmlNotice')}</p>
      <iframe sandbox="" srcDoc={PAGE_POLICY + content} title={t('session2.pagePreview')} />
    </div>
  );
}

function BinarySummary({ project, body }: { project: string; body: FileBody }) {
  const [error, setError] = useState('');
  return (
    <div className="bin-summary">
      <Icon name="chip" size={28} />
      <strong>{describeBinary(body.head_hex ?? '', body.path)}</strong>
      <span className="hint">{bytes(body.size)}</span>
      <p className="hint">{t('session2.binaryHint')}</p>
      <button type="button" className="btn outline small" onClick={() => downloadFile(project, body.path).catch((e) => setError((e as Error).message))}>
        <Icon name="download" size={14} />{t('session2.download')}
      </button>
      {error && <div className="notice">{error}</div>}
    </div>
  );
}

function pretty(text: string): string | null {
  try { return JSON.stringify(JSON.parse(text), null, 2); } catch { return null; }
}

function JsonFormatted({ content, wrap, fallback }: { content: string; wrap: boolean; fallback: ReactNode }) {
  const formatted = useMemo(() => pretty(content), [content]);
  if (formatted == null) return <><div className="notice">{t('session2.invalidJson')}</div>{fallback}</>;
  return <CodeView text={formatted} lang="c" wrap={wrap} />;
}

/** A table you can pick a row from; the picked row's detail shows below it. */
function Grid({ columns, rows, picked, onPick, label, cap = 2000 }: {
  columns: string[];
  rows: string[][];
  picked: number | null;
  onPick: (i: number | null) => void;
  label: string;
  cap?: number;
}) {
  const shown = rows.slice(0, cap);
  return (
    <div className="grid-view" role="region" aria-label={label}>
      <table>
        <thead><tr><th className="n">#</th>{columns.map((c, i) => <th key={i}>{c}</th>)}</tr></thead>
        <tbody>
          {shown.map((r, i) => (
            <tr key={i} aria-selected={picked === i} tabIndex={0}
                onClick={() => onPick(picked === i ? null : i)}
                onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onPick(picked === i ? null : i); } }}>
              <td className="n">{i + 1}</td>
              {columns.map((_, j) => <td key={j} title={r[j]}>{r[j]}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
      {rows.length > cap && <p className="hint">{t('session2.showingFirstRows', { cap: cap.toLocaleString(locale()), total: rows.length.toLocaleString(locale()) })}</p>}
    </div>
  );
}

function cellText(v: unknown): string {
  if (v == null) return '';
  if (typeof v === 'object') return JSON.stringify(v);
  return String(v);
}

function JsonlRecords({ content, wrap }: { content: string; wrap: boolean }) {
  const { records, bad } = useMemo(() => {
    const out: unknown[] = [];
    let bad = 0;
    for (const line of content.split('\n')) {
      if (!line.trim()) continue;
      try { out.push(JSON.parse(line)); } catch { bad++; }
    }
    return { records: out, bad };
  }, [content]);
  const columns = useMemo(() => {
    const keys: string[] = [];
    for (const r of records) {
      if (r && typeof r === 'object' && !Array.isArray(r)) {
        for (const k of Object.keys(r)) if (!keys.includes(k)) keys.push(k);
      }
      if (keys.length >= 8) break;
    }
    return keys.slice(0, 8);
  }, [records]);
  const [picked, setPicked] = useState<number | null>(null);
  if (!records.length) return <p className="hint">{t('session2.noRecords')}</p>;
  const rows = records.map((r) => columns.length
    ? columns.map((c) => cellText((r as Record<string, unknown>)?.[c]))
    : [cellText(r)]);
  return (
    <div className="split-view">
      <Grid columns={columns.length ? columns : [t('session2.valueCol')]} rows={rows} picked={picked} onPick={setPicked} label={t('session2.records')} />
      {bad > 0 && <p className="hint">{bad === 1 ? t('session2.badLineOne', { n: bad }) : t('session2.badLineOther', { n: bad })}</p>}
      {picked != null && (
        <div className="split-detail">
          <div className="detail-head"><strong>{t('session2.recordN', { n: picked + 1 })}</strong><span className="spacer" />
            <button type="button" className="icon-btn sm" aria-label={t('session2.closeRecord')} onClick={() => setPicked(null)}><Icon name="close" size={14} /></button>
          </div>
          <CodeView text={JSON.stringify(records[picked], null, 2)} lang="c" wrap={wrap} />
        </div>
      )}
    </div>
  );
}

function parseDelimited(text: string, sep: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = '';
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"' && text[i + 1] === '"') { cell += '"'; i++; }
      else if (c === '"') quoted = false;
      else cell += c;
    } else if (c === '"' && cell === '') quoted = true;
    else if (c === sep) { row.push(cell); cell = ''; }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(cell); rows.push(row); row = []; cell = '';
    } else cell += c;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows.filter((r) => r.some((c) => c !== ''));
}

function CsvTable({ content, tab }: { content: string; tab: boolean }) {
  const rows = useMemo(() => parseDelimited(content, tab ? '\t' : ','), [content, tab]);
  const [picked, setPicked] = useState<number | null>(null);
  if (!rows.length) return <p className="hint">{t('session2.fileEmpty')}</p>;
  const [head, ...body] = rows;
  return <Grid columns={head} rows={body} picked={picked} onPick={setPicked} label={t('session2.table')} />;
}

interface HarHeader { name: string; value: string }
interface HarEntry {
  startedDateTime?: string;
  time?: number;
  serverIPAddress?: string;
  request: { method: string; url: string; httpVersion?: string; headers?: HarHeader[]; postData?: { mimeType?: string; text?: string } };
  response: { status: number; statusText?: string; headers?: HarHeader[]; content?: { size?: number; mimeType?: string; text?: string; encoding?: string } };
}

function shortType(mime: string | undefined): string {
  if (!mime) return '';
  const m = mime.split(';')[0].trim().toLowerCase();
  if (m.includes('json')) return 'json';
  if (m.includes('javascript')) return 'script';
  if (m === 'text/html') return 'document';
  if (m === 'text/css') return 'stylesheet';
  if (m.startsWith('image/')) return 'image';
  if (m.startsWith('font/') || m.includes('font')) return 'font';
  return m.split('/').pop() ?? m;
}

function pathOf(url: string): string {
  try { const u = new URL(url); return u.host + u.pathname + u.search; } catch { return url; }
}

function HeaderList({ headers }: { headers?: HarHeader[] }) {
  if (!headers?.length) return <p className="hint">{t('session2.noneRecorded')}</p>;
  return (
    <dl className="kv">
      {headers.map((h, i) => <div key={i} style={{ display: 'contents' }}><dt>{h.name}</dt><dd>{h.value}</dd></div>)}
    </dl>
  );
}

function BodyView({ text, mime, encoding, wrap }: { text?: string; mime?: string; encoding?: string; wrap: boolean }) {
  if (!text) return <p className="hint">{t('session2.noBodyRecorded')}</p>;
  if (encoding === 'base64') return <p className="hint">{t('session2.binaryBody', { mime: mime || t('session2.unknownType'), size: bytes(Math.floor(text.length * 0.75)) })}</p>;
  const json = mime?.includes('json') ? pretty(text) : null;
  return <CodeView text={json ?? text} lang={json ? 'c' : 'plain'} wrap={wrap} />;
}

function HarView({ content, wrap, fallback }: { content: string; wrap: boolean; fallback: ReactNode }) {
  const entries = useMemo<HarEntry[] | null>(() => {
    try {
      const parsed = JSON.parse(content);
      return Array.isArray(parsed?.log?.entries) ? parsed.log.entries : null;
    } catch { return null; }
  }, [content]);
  const [filter, setFilter] = useState('');
  const [picked, setPicked] = useState<number | null>(null);
  if (!entries) return <><div className="notice">{t('session2.invalidHar')}</div>{fallback}</>;
  const want = filter.trim().toLowerCase();
  const shown = entries.map((e, i) => ({ e, i })).filter(({ e }) => !want || e.request.url.toLowerCase().includes(want)
    || e.request.method.toLowerCase() === want || String(e.response.status) === want);
  const rows = shown.map(({ e }) => [
    e.request.method,
    String(e.response.status || '—'),
    shortType(e.response.content?.mimeType),
    pathOf(e.request.url),
    e.response.content?.size != null && e.response.content.size >= 0 ? bytes(e.response.content.size) : '',
    // HAR writes -1 for a time it doesn't know.
    e.time != null && e.time >= 0 ? `${Math.round(e.time)} ms` : '',
  ]);
  const entry = picked != null ? shown[picked]?.e : undefined;
  return (
    <div className="split-view">
      <div className="har-bar">
        <input type="search" placeholder={t('session2.harFilter')} value={filter}
               onChange={(e) => { setFilter(e.target.value); setPicked(null); }} aria-label={t('session2.filterRequests')} />
        <span className="hint">{shown.length === entries.length ? t('session2.requestsCount', { n: entries.length }) : t('session2.requestsOf', { shown: shown.length, total: entries.length })}</span>
      </div>
      <Grid columns={['Method', t('session2.rowStatus'), t('session2.colType'), 'URL', t('session2.colSize'), t('session2.rowTime')]} rows={rows} picked={picked} onPick={setPicked} label={t('session2.requests')} />
      {entry && (
        <div className="split-detail">
          <div className="detail-head">
            <strong className="mono">{entry.request.method} {entry.response.status} {entry.response.statusText ?? ''}</strong>
            <span className="spacer" />
            <button type="button" className="icon-btn sm" aria-label={t('session2.closeRequest')} onClick={() => setPicked(null)}><Icon name="close" size={14} /></button>
          </div>
          <p className="mono har-url">{entry.request.url}</p>
          <dl className="kv">
            {entry.startedDateTime && <><dt>{t('session2.started')}</dt><dd>{entry.startedDateTime}</dd></>}
            {entry.serverIPAddress && <><dt>{t('session2.server')}</dt><dd>{entry.serverIPAddress}</dd></>}
            {entry.request.httpVersion && <><dt>{t('session2.protocol')}</dt><dd>{entry.request.httpVersion}</dd></>}
          </dl>
          <p className="sec-label">{t('session2.requestHeaders')}</p>
          <HeaderList headers={entry.request.headers} />
          {entry.request.postData?.text && (
            <><p className="sec-label">{t('session2.requestBody')}</p><BodyView text={entry.request.postData.text} mime={entry.request.postData.mimeType} wrap={wrap} /></>
          )}
          <p className="sec-label">{t('session2.responseHeaders')}</p>
          <HeaderList headers={entry.response.headers} />
          <p className="sec-label">{t('session2.responseBody')}</p>
          <BodyView text={entry.response.content?.text} mime={entry.response.content?.mimeType} encoding={entry.response.content?.encoding} wrap={wrap} />
        </div>
      )}
    </div>
  );
}
