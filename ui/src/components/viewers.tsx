import { Link } from './Link';
import { Fragment, memo, useMemo, type ReactNode } from 'react';
import { locale, t } from '../lib/i18n';
import { diffLines } from '../lib/diff';
import { highlightLines, langOf, type Lang } from '../lib/highlight';

const MAX_LINES = 6000;

/** An issue on one line of code: a mark on the line, a small tag, and a card on hover. */
export interface LineIssue { sev: string; title: string; body?: ReactNode }

const SEV_RANK = ['critical', 'high', 'medium', 'low', 'info'];
const worstOf = (list: LineIssue[]) => [...list].sort((a, b) => SEV_RANK.indexOf(a.sev) - SEV_RANK.indexOf(b.sev))[0];

export const CodeView = memo(function CodeView({ text, path, lang, marks, issues, selected, onLine, wrap }: {
  text: string;
  path?: string;
  lang?: Lang;
  /** Wrap long lines instead of scrolling sideways. */
  wrap?: boolean;
  /** Notes shown under a line, keyed by 1-based line number. */
  marks?: Map<number, ReactNode>;
  /** Issues on lines (1-based): marked on the line, explained on hover. */
  issues?: Map<number, LineIssue[]>;
  selected?: number | null;
  onLine?: (line: number) => void;
}) {
  const { rows, cut } = useMemo(() => {
    const all = text.replace(/\r\n?/g, '\n').split('\n');
    const lines = all.slice(0, MAX_LINES);
    return { rows: highlightLines(lines, lang ?? langOf(path)), cut: all.length - lines.length };
  }, [text, path, lang]);
  return (
    <div className={'code' + (wrap ? ' wrap' : '')}>
      <table>
        <tbody>
          {rows.map((node, i) => {
            const mark = marks?.get(i + 1);
            const here = issues?.get(i + 1);
            const worst = here?.length ? worstOf(here) : null;
            const cls = [mark ? 'hot' : '', worst ? `issue sev-${worst.sev}` : '', selected === i + 1 ? 'sel' : ''].filter(Boolean).join(' ') || undefined;
            return (
              <Fragment key={i}>
                <tr className={cls} data-line={i + 1}>
                  <td className={'n' + (onLine ? ' pick' : '')} onClick={onLine ? () => onLine(i + 1) : undefined}>{i + 1}</td>
                  <td>
                    {worst ? <span className="ln">{node}</span> : node}
                    {worst && here && (
                      <span className="issue-at">
                        <span className={'issue-tag sev-' + worst.sev} tabIndex={0}>{worst.sev}{here.length > 1 ? ` +${here.length - 1}` : ''}</span>
                        <span className="issue-card" role="tooltip">
                          {here.map((x, n) => (
                            <span key={n} className={'issue-item sev-' + x.sev}>
                              <span className="issue-head"><b className="sev">{x.sev}</b><span className="t">{x.title}</span></span>
                              {x.body}
                            </span>
                          ))}
                        </span>
                      </span>
                    )}
                  </td>
                </tr>
                {mark && <tr className="mark"><td /><td>{mark}</td></tr>}
              </Fragment>
            );
          })}
          {cut > 0 && <tr className="gap"><td /><td>{t('session2.moreLinesHidden', { n: cut.toLocaleString(locale()) })}</td></tr>}
        </tbody>
      </table>
    </div>
  );
});

export const DiffView = memo(function DiffView({ before, after, path }: { before: string; after: string; path: string }) {
  const rows = useMemo(() => diffLines(before, after), [before, after]);
  const lang = langOf(path);
  const painted = useMemo(
    () => highlightLines(rows.map((r) => (r.op === 'gap' ? '' : r.text)), lang),
    [rows, lang],
  );
  return (
    <div className="code">
      <table>
        <tbody>
          {rows.map((r, i) =>
            r.op === 'gap' ? (
              <tr key={i} className="gap"><td colSpan={2} /><td>⋯ {t('session2.unchangedLines', { n: r.hidden })}</td></tr>
            ) : (
              // One gutter: a removed line shows its old number, every other line its new one.
              <tr key={i} className={r.op === '+' ? 'add' : r.op === '-' ? 'del' : undefined}>
                <td className="n">{(r.op === '-' ? r.a : r.b) ?? ''}</td>
                <td className="mk">{r.op === '+' ? '+' : r.op === '-' ? '−' : ''}</td>
                <td>{painted[i]}</td>
              </tr>
            ),
          )}
        </tbody>
      </table>
    </div>
  );
});

export function Terminal({ command, exit, stdout, stderr, live }:
  { command?: string; exit?: number | null; stdout?: string; stderr?: string; live?: string[] }) {
  return (
    <pre className="term">
      {command ? <span className="cmd">$ {command}{'\n'}</span> : null}
      {stdout}
      {stderr ? <span className="err">{stdout && !stdout.endsWith('\n') ? '\n' : ''}{stderr}</span> : null}
      {live?.length ? live.join('\n') : null}
      {!stdout && !stderr && !live?.length ? <span className="mut">{t('session2.noOutput')}</span> : null}
      {exit != null ? <span className="mut">{'\n'}exit {exit}</span> : null}
    </pre>
  );
}

export function HexView({ hex }: { hex: string }) {
  const rows: ReactNode[] = [];
  for (let off = 0; off < hex.length / 2; off += 16) {
    const chunk = hex.slice(off * 2, off * 2 + 32);
    const pairs = chunk.match(/../g) ?? [];
    const ascii = pairs.map((p) => {
      const c = parseInt(p, 16);
      return c >= 32 && c < 127 ? String.fromCharCode(c) : '.';
    }).join('');
    rows.push(
      <tr key={off}>
        <td className="n">{off.toString(16).padStart(8, '0')}</td>
        <td>{pairs.join(' ').padEnd(47, ' ')}</td>
        <td className="tk-com">{ascii}</td>
      </tr>,
    );
  }
  return <div className="code"><table><tbody>{rows}</tbody></table></div>;
}

/** A tool's raw result: short values as a list, long text as code, the rest as JSON. */
export function DataView({ content, lang }: { content: string; lang?: Lang }) {
  let parsed: unknown;
  try { parsed = JSON.parse(content); } catch { return <CodeView text={content} lang="plain" />; }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return <CodeView text={JSON.stringify(parsed, null, 2)} lang="c" />;
  }
  const short: Array<[string, string]> = [];
  const blocks: ReactNode[] = [];
  for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
    if (value == null) continue;
    if (typeof value === 'string' && (value.includes('\n') || value.length > 160)) {
      blocks.push(<div key={key}><p className="sec-label">{key}</p><CodeView text={value} lang={lang ?? 'plain'} /></div>);
    } else if (typeof value !== 'object') {
      short.push([key, String(value)]);
    } else if (Array.isArray(value) && value.every((v) => typeof v !== 'object') && value.length <= 200) {
      short.push([key, value.join(', ')]);
    } else {
      blocks.push(<div key={key}><p className="sec-label">{key}</p><CodeView text={JSON.stringify(value, null, 2)} lang="c" /></div>);
    }
  }
  return (
    <>
      {short.length > 0 && (
        <dl className="kv">{short.map(([k, v]) => <Fragment key={k}><dt>{k}</dt><dd>{v}</dd></Fragment>)}</dl>
      )}
      {blocks}
    </>
  );
}

export function SiteCard({ link, title }: { link: string; title: string }) {
  return (
    <div className="site">
      <b>{title || t('session2.page')}</b>
      <Link href={link}><span>{link}</span></Link>
    </div>
  );
}

export function Screenshot({ src, alt }: { src: string; alt: string }) {
  return src.startsWith('data:image/') ? <img className="shot" src={src} alt={alt || t('session2.screenshot')} /> : null;
}
