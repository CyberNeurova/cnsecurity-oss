// The downloadable report: one self-contained, print-ready HTML document with
// the CN Security / CyberNeurova mark, a summary, one card per finding with its
// proof, the agents' write-up and the screenshots. Saved as HTML, or printed
// to PDF from a window of its own.
import { renderToStaticMarkup } from 'react-dom/server';
import type { Chain, Finding } from '../api/types';
import { Markdown } from '../components/Markdown';
import { isProven, severityOf, SEVERITIES } from './format';
import { api, type Patch } from '../api/client';
import { diffLines, type DiffRow } from './diff';
import { codeSpot } from '../components/session/ReviewTab';

export interface ReportShot { caption: string; goal: string; dataUrl: string }

/** The cover, written by an agent from the run's record (what was actually tested). */
export interface ReportBrief { tested: string; not_tested: string; method: string; summary: string }

/** A code review's part of the report: issues by file with a few lines of code
 * around each, and the patches the run applied. */
export interface ReportCode {
  files: Array<{ path: string; patched: boolean; issues: Array<{ f: Finding; line: number | null; excerpt: Array<{ n: number; text: string; hit: boolean }> }> }>;
  patches: Array<{ path: string; time: number; undone: boolean; created: boolean; rows: DiffRow[] }>;
}

export interface ReportInput {
  /** A code review: issues grouped by file, and the patches applied. */
  code?: ReportCode | null;
  /** Reviewed against the run's record; without it the cover shows the scope as typed. */
  brief?: ReportBrief | null;
  title: string;
  target: string;
  scope: string;
  mode: string;
  run: string;
  /** The run's finish time (unix seconds), or now. */
  when: number;
  /** The agents' write-up (Markdown). */
  narrative: string | null;
  findings: Finding[];
  info: Finding[];
  shots: ReportShot[];
  /** Findings this run joined into larger attacks (ChainsWrite). */
  chains?: Chain[];
}

const MARK = (
  <svg width="44" height="44" viewBox="0 0 512 512" aria-hidden="true">
    <rect width="512" height="512" rx="96" fill="#0B1221" />
    <g fill="none" stroke="#2FE0C7" strokeWidth="26" strokeLinecap="round" strokeLinejoin="round">
      <path d="M165 232 L96 168" /><path d="M158 285 L82 290" /><path d="M168 322 L100 380" />
      <path d="M276 258 Q346 244 368 200 Q380 174 376 156" /><line x1="374" y1="154" x2="420" y2="124" />
    </g>
    <g fill="#2FE0C7"><circle cx="220" cy="270" r="58" /><circle cx="374" cy="154" r="22" /><circle cx="422" cy="122" r="15" /></g>
  </svg>
);

const SEV_LABEL: Record<string, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };

const CSS = `
@page { size: A4; margin: 18mm 16mm 20mm; @bottom-left { content: "CN Security · Confidential"; font: 9px Inter, Arial, sans-serif; color: #6e6a62; } @bottom-right { content: "Page " counter(page) " of " counter(pages); font: 9px Inter, Arial, sans-serif; color: #6e6a62; } }
* { box-sizing: border-box; }
html { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
body { margin: 0; font: 10.5pt/1.55 Inter, "Segoe UI", Arial, sans-serif; color: #1f1e1d; background: #fff; }
.doc { max-width: 820px; margin: 0 auto; padding: 24px; }
h1, h2, h3 { line-height: 1.25; margin: 0 0 .5em; break-after: avoid; }
h2 { font-size: 17pt; margin-top: 4px; padding-bottom: 6px; border-bottom: 2px solid #0d7366; }
h3 { font-size: 12.5pt; }
p, li, td, th, dd, figcaption, .md { overflow-wrap: anywhere; word-break: break-word; }
pre, code { font: 9pt/1.5 "SFMono-Regular", Menlo, Consolas, monospace; }
pre { white-space: pre-wrap; overflow-wrap: anywhere; background: #f6f4ef; border: 1px solid #e6e3db; border-radius: 6px; padding: 8px 10px; margin: 4px 0 10px; }
img { max-width: 100%; }
table { width: 100%; border-collapse: collapse; table-layout: fixed; }
th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid #e6e3db; vertical-align: top; font-size: 9.5pt; }
th { color: #6e6a62; font-weight: 600; font-size: 8.5pt; text-transform: uppercase; letter-spacing: .04em; }
.page { break-after: page; }
.cover { min-height: 240mm; display: flex; flex-direction: column; }
.brand { display: flex; align-items: center; gap: 12px; }
.brand b { font-size: 16pt; letter-spacing: -.01em; }
.brand span { display: block; color: #6e6a62; font-size: 9.5pt; }
.cover-main { margin-top: 26mm; }
.cover-stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin: 18px 0 0; }
.cover-summary { margin-top: 16px; padding: 12px 14px; border-radius: 8px; background: #f3f1ec; break-inside: avoid; }
.cover-summary b { display: block; font-size: 8.5pt; text-transform: uppercase; letter-spacing: .06em; color: #0d7366; margin-bottom: 4px; }
.cover-summary p { margin: 0; }
.cover-main .kicker { color: #0d7366; font-weight: 700; text-transform: uppercase; letter-spacing: .08em; font-size: 9pt; }
.cover-main h1 { font-size: 26pt; margin: 8px 0 14px; }
.meta { display: grid; grid-template-columns: 36mm 1fr; gap: 6px 12px; margin: 0; }
.meta dt { color: #6e6a62; font-size: 9pt; } .meta dd { margin: 0; white-space: pre-line; overflow-wrap: anywhere; }
.cover-foot { margin-top: auto; padding-top: 12px; border-top: 1px solid #e6e3db; color: #6e6a62; font-size: 8.5pt; }
.tiles { display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; margin: 10px 0 16px; }
.tile { border: 1px solid #e6e3db; border-radius: 8px; padding: 10px; break-inside: avoid; }
.tile b { display: block; font-size: 18pt; } .tile span { font-size: 8.5pt; color: #6e6a62; }
.sev { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 8pt; font-weight: 700; color: #fff; text-transform: uppercase; letter-spacing: .04em; }
.sev-critical { background: #b3261e; } .sev-high { background: #b4491a; } .sev-medium { background: #8a6d00; } .sev-low { background: #2f7d4f; } .sev-info { background: #6e6a62; }
.tile.sev-critical, .tile.sev-high, .tile.sev-medium, .tile.sev-low, .tile.sev-info { background: none; color: inherit; border-top: 4px solid; }
.tile.sev-critical { border-top-color: #b3261e; } .tile.sev-high { border-top-color: #b4491a; } .tile.sev-medium { border-top-color: #8a6d00; } .tile.sev-low { border-top-color: #2f7d4f; } .tile.sev-info { border-top-color: #6e6a62; }
.finding { border: 1px solid #e6e3db; border-radius: 10px; margin: 0 0 14px; overflow: hidden; }
.finding > header { padding: 10px 14px; border-left: 6px solid #6e6a62; background: #faf9f5; break-inside: avoid; break-after: avoid; }
.finding.critical > header { border-left-color: #b3261e; } .finding.high > header { border-left-color: #b4491a; } .finding.medium > header { border-left-color: #8a6d00; } .finding.low > header { border-left-color: #2f7d4f; }
.finding > header h3 { margin: 4px 0 2px; }
.finding .where { color: #4a4741; font-size: 9pt; overflow-wrap: anywhere; }
.finding .body { padding: 6px 14px 10px; }
.finding .part { break-inside: avoid; margin-top: 8px; }
.finding ol.path { margin: 4px 0 0; padding-left: 18px; }
.finding ol.path li { margin: 2px 0; }
.finding ol.path .path-source b { color: #2f56c9; }
.finding ol.path .path-sink b { color: #b3261e; }
.finding .part > b { display: block; font-size: 8.5pt; text-transform: uppercase; letter-spacing: .05em; color: #6e6a62; margin-bottom: 2px; }
.proof { border: 1px solid #9ec9c1; background: #eef7f5; border-radius: 8px; padding: 8px 10px; }
.proof .ok { color: #0d7366; font-weight: 600; font-size: 8.5pt; }
.shots { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
figure { margin: 0; break-inside: avoid; border: 1px solid #e6e3db; border-radius: 8px; padding: 6px; }
figure img { display: block; width: 100%; border-radius: 4px; }
figcaption { font-size: 8.5pt; color: #4a4741; margin-top: 4px; }
.muted { color: #6e6a62; }
.md table { margin: 8px 0; } .md blockquote { margin: 6px 0; padding-left: 10px; border-left: 3px solid #e6e3db; color: #4a4741; }
a { color: #0d7366; }
.file-block { border: 1px solid #e6e3db; border-radius: 10px; margin: 0 0 14px; overflow: hidden; }
.file-block > header { display: flex; justify-content: space-between; gap: 10px; align-items: baseline; padding: 8px 12px; background: #f3f1ec; border-bottom: 1px solid #e6e3db; break-after: avoid; }
.file-block > header code { font-weight: 600; overflow-wrap: anywhere; }
.code-issue { padding: 10px 12px; border-left: 4px solid #6e6a62; break-inside: avoid; }
.code-issue + .code-issue { border-top: 1px solid #e6e3db; }
.code-issue.critical { border-left-color: #b3261e; } .code-issue.high { border-left-color: #b4491a; } .code-issue.medium { border-left-color: #8a6d00; } .code-issue.low { border-left-color: #2f7d4f; }
.ci-head { display: flex; flex-wrap: wrap; gap: 8px; align-items: baseline; margin-bottom: 6px; }
.excerpt, .diff { width: 100%; border-collapse: collapse; table-layout: fixed; margin: 4px 0 8px; background: #f6f4ef; border-radius: 6px; }
.excerpt td, .diff td { padding: 0 8px; border: 0; vertical-align: top; }
.excerpt pre, .diff pre { margin: 0; padding: 0; border: 0; background: none; white-space: pre-wrap; overflow-wrap: anywhere; font-size: 8.5pt; }
.excerpt td.ln, .diff td.ln { width: 9mm; color: #8a857b; text-align: right; font: 8pt/1.5 Menlo, Consolas, monospace; }
.excerpt tr.hit td { background: #fbe3e1; } .excerpt tr.hit td.ln { color: #b3261e; font-weight: 700; }
.diff tr.add td { background: #e3f3e8; } .diff tr.add pre { color: #1d5e36; }
.diff tr.del td { background: #fbe3e1; } .diff tr.del pre { color: #8c1d17; }
.diff tr.gap td { color: #8a857b; font-size: 8pt; padding: 3px 8px; background: #efece5; }
.diff td.mk { width: 5mm; padding: 0; text-align: center; font: 700 9pt/1.5 Menlo, Consolas, monospace; }
.diff tr.add td.mk { color: #1d5e36; } .diff tr.del td.mk { color: #8c1d17; }
.diff tr.add td.ln { box-shadow: inset 3px 0 0 #2f7d4f; color: #2f7d4f; } .diff tr.del td.ln { box-shadow: inset 3px 0 0 #b3261e; color: #b3261e; }
.fix { margin-top: 6px; } .fix > b { display: block; font-size: 8.5pt; text-transform: uppercase; letter-spacing: .05em; color: #6e6a62; }
@media screen { body { background: #ecebe6; } .page, .sheet { background: #fff; box-shadow: 0 1px 3px #0002; margin: 0 auto 18px; padding: 18mm 16mm; max-width: 210mm; } .doc { padding: 18px 0; max-width: none; } }
`;

function Part({ name, children }: { name: string; children: React.ReactNode }) {
  return <div className="part"><b>{name}</b>{children}</div>;
}

function FindingCard({ f, n }: { f: Finding; n: number }) {
  const s = severityOf(f.severity);
  const verified = f.proof?.state === 'verified';
  return (
    <article className={'finding ' + s} id={'f' + n}>
      <header>
        <span className={'sev sev-' + s}>{SEV_LABEL[s] ?? s}</span> <span className="muted">#{n}{f.category ? ` · ${f.category}` : ''}</span>
        <h3>{f.title ?? 'Untitled finding'}</h3>
        {f.target && <div className="where">{f.target}</div>}
      </header>
      <div className="body">
        {f.description && <Part name="Description"><div className="md"><Markdown source={f.description} /></div></Part>}
        {f.path && f.path.length > 0 && (
          <Part name="Path">
            <ol className="path">
              {f.path.map((p, i) => (
                <li key={i} className={'path-' + (p.role === 'source' || p.role === 'sink' ? p.role : 'step')}>
                  <b>{p.role === 'source' ? 'Source' : p.role === 'sink' ? 'Sink' : 'Step'}</b> <code>{p.file}:{p.line}</code>{p.label ? <> · <code>{p.label}</code></> : null}
                </li>
              ))}
            </ol>
          </Part>
        )}
        {f.business_impact && <Part name="Impact"><p>{f.business_impact}</p></Part>}
        {(f.proof_quote || f.evidence) && (
          <Part name="Proof">
            <div className="proof">
              {verified && <div className="ok">✓ Quoted from the captured response{f.proof_request != null ? ` (request #${f.proof_request})` : ''}</div>}
              {f.proof_quote && <pre>{f.proof_quote}</pre>}
              {f.evidence && f.evidence !== f.proof_quote && <pre>{f.evidence}</pre>}
            </div>
          </Part>
        )}
        {f.poc && <Part name="How to reproduce"><pre>{f.poc}</pre></Part>}
        {f.remediation && <Part name="Fix"><div className="md"><Markdown source={f.remediation} /></div></Part>}
      </div>
    </article>
  );
}

function CodeFiles({ code, numbers }: { code: ReportCode; numbers: Map<Finding, number> }) {
  return (
    <>
      {code.files.map((file) => (
        <article key={file.path} className="file-block">
          <header>
            <code>{file.path}</code>
            <span className="muted">{file.issues.length === 1 ? '1 issue' : `${file.issues.length} issues`}{file.patched ? ' · patched below (the lines shown are after the patch)' : ''}</span>
          </header>
          {file.issues.map(({ f, line, excerpt }, i) => {
            const s = severityOf(f.severity);
            return (
              <div key={i} className={'code-issue ' + s} id={'f' + (numbers.get(f) ?? '')}>
                <div className="ci-head">
                  <span className={'sev sev-' + s}>{SEV_LABEL[s] ?? s}</span>
                  <b>{f.title}</b>
                  <span className="muted">{line ? `line ${line}` : ''}{f.category ? ` · ${f.category}` : ''}</span>
                </div>
                {excerpt.length > 0 && (
                  <table className="excerpt"><colgroup><col style={{ width: '10mm' }} /><col /></colgroup><tbody>
                    {excerpt.map((l) => <tr key={l.n} className={l.hit ? 'hit' : undefined}><td className="ln">{l.n}</td><td><pre>{l.text || ' '}</pre></td></tr>)}
                  </tbody></table>
                )}
                {f.description && <p>{f.description}</p>}
                {f.remediation && <div className="fix"><b>Fix</b><div className="md"><Markdown source={f.remediation} /></div></div>}
              </div>
            );
          })}
        </article>
      ))}
    </>
  );
}

function PatchList({ patches }: { patches: ReportCode['patches'] }) {
  return (
    <>
      {patches.map((p, i) => (
        <article key={i} className="file-block">
          <header>
            <code>{p.path}</code>
            <span className="muted">{p.created ? 'new file · ' : ''}{new Date(p.time * 1000).toLocaleString()}{p.undone ? ' · undone' : ''}</span>
          </header>
          <table className="diff"><colgroup><col style={{ width: '10mm' }} /><col style={{ width: '5mm' }} /><col /></colgroup><tbody>
            {p.rows.map((r, n) => r.op === 'gap'
              ? <tr key={n} className="gap"><td /><td /><td>⋯ {r.hidden === 1 ? '1 unchanged line' : `${r.hidden} unchanged lines`}</td></tr>
              : (
                // One gutter: a removed line shows its old number, every other line its new one.
                <tr key={n} className={r.op === '+' ? 'add' : r.op === '-' ? 'del' : undefined}>
                  <td className="ln">{(r.op === '-' ? r.a : r.b) ?? ''}</td>
                  <td className="mk">{r.op === '+' ? '+' : r.op === '-' ? '−' : ''}</td>
                  <td><pre>{r.text || ' '}</pre></td>
                </tr>
              ))}
          </tbody></table>
        </article>
      ))}
    </>
  );
}

/** Add a code review's part: each file's issues with a few lines around them, and the patches. */
export async function withCode(project: string, run: string, given: ReportInput): Promise<ReportInput> {
  const chains = await api.chains(project).then((all) => all.filter((c) => c.run === run), () => [] as Chain[]);
  const r: ReportInput = chains.length ? { ...given, chains } : given;
  const coded = r.findings.filter((f) => isProven(f) && codeSpot(f.target));
  const patches = await api.patches(project).catch(() => [] as Patch[]);
  const mine = patches.filter((p) => p.run === run);
  if (!coded.length && !mine.length) return r;
  const byFile = new Map<string, Finding[]>();
  for (const f of coded) {
    const at = codeSpot(f.target)!;
    byFile.set(at.path, [...(byFile.get(at.path) ?? []), f]);
  }
  const files: ReportCode['files'] = [];
  for (const [path, list] of byFile) {
    const text = await api.file(project, path).then((b) => b.content, () => '');
    const lines = text.split('\n');
    const issues = list
      .sort((a, b) => SEVERITIES.indexOf(severityOf(a.severity)) - SEVERITIES.indexOf(severityOf(b.severity)))
      .map((f) => {
        const line = codeSpot(f.target)!.line;
        const excerpt = line && lines.length >= line
          ? lines.slice(Math.max(0, line - 4), Math.min(lines.length, line + 3)).map((t, i) => {
              const n = Math.max(1, line - 3) + i;
              return { n, text: t.length > 160 ? t.slice(0, 160) + '…' : t, hit: n === line };
            })
          : [];
        return { f, line, excerpt };
      });
    files.push({ path, issues, patched: mine.some((p) => p.path === path && !p.undone) });
  }
  files.sort((a, b) => a.path.localeCompare(b.path));
  const patchRows = mine.filter((p) => p.after != null).map((p) => ({
    path: p.path, time: p.time, undone: p.undone, created: p.before == null,
    rows: diffLines(p.before ?? '', p.after ?? '', 2).slice(0, 80),
  }));
  return { ...r, code: { files, patches: patchRows } };
}

function Doc({ r }: { r: ReportInput }) {
  const proven = r.findings.filter(isProven).sort((a, b) => SEVERITIES.indexOf(severityOf(a.severity)) - SEVERITIES.indexOf(severityOf(b.severity)));
  const unproven = r.findings.filter((f) => !isProven(f));
  const count = (s: string) => proven.filter((f) => severityOf(f.severity) === s).length;
  // Numbered once, in severity order; code issues sit under their file instead of as cards.
  const numbers = new Map(proven.map((f, i) => [f, i + 1] as const));
  const inFiles = new Set(r.code?.files.flatMap((x) => x.issues.map((i) => i.f)) ?? []);
  const otherFindings = proven.filter((f) => !inFiles.has(f));
  const date = new Date(r.when * 1000).toLocaleDateString(undefined, { year: 'numeric', month: 'long', day: 'numeric' });
  return (
    <div className="doc">
      <section className="page cover">
        <div className="brand">{MARK}<div><b>CN Security</b><span>by CyberNeurova</span></div></div>
        <div className="cover-main">
          <div className="kicker">Security assessment report</div>
          <h1>{r.title || r.target}</h1>
          <dl className="meta">
            <dt>Target</dt><dd>{r.target}</dd>
            {r.brief?.tested ? <><dt>What was tested</dt><dd>{r.brief.tested}</dd></> : r.scope && <><dt>Scope</dt><dd>{r.scope}</dd></>}
            {r.brief?.not_tested && <><dt>Not tested</dt><dd>{r.brief.not_tested}</dd></>}
            {r.brief?.method && <><dt>Method</dt><dd>{r.brief.method}</dd></>}
            {r.mode && <><dt>Engagement</dt><dd>{r.mode}</dd></>}
            <dt>Date</dt><dd>{date}</dd>
            <dt>Run</dt><dd>{r.run.slice(0, 8)}</dd>
          </dl>
          <div className="cover-stats">
            {['critical', 'high', 'medium', 'low'].map((s) => <div key={s} className={'tile sev-' + s}><b>{count(s)}</b><span>{SEV_LABEL[s]}</span></div>)}
          </div>
          {r.brief?.summary && <div className="cover-summary"><b>In short</b><p>{r.brief.summary}</p></div>}
        </div>
        <div className="cover-foot">Confidential. Prepared with CN Security for the owner of the target named above, who authorized this testing. Every finding below is backed by a quote from what the run observed.</div>
      </section>

      <section className="page">
        <h2>Summary</h2>
        <div className="tiles">
          {['critical', 'high', 'medium', 'low'].map((s) => <div key={s} className={'tile sev-' + s}><b>{count(s)}</b><span>{SEV_LABEL[s]}</span></div>)}
          <div className="tile sev-info"><b>{r.info.length}</b><span>Info items</span></div>
        </div>
        <p>{proven.length ? `${proven.length} proven finding${proven.length === 1 ? '' : 's'}.` : 'No proven findings.'}{unproven.length ? ` ${unproven.length} more had no proof and are listed apart; they are not counted.` : ''}</p>
        {proven.length > 0 && (
          <table>
            <colgroup><col style={{ width: '10%' }} /><col style={{ width: '14%' }} /><col style={{ width: '42%' }} /><col style={{ width: '34%' }} /></colgroup>
            <thead><tr><th>#</th><th>Severity</th><th>Finding</th><th>Where</th></tr></thead>
            <tbody>
              {proven.map((f, i) => (
                <tr key={f.id ?? i}><td><a href={'#f' + (i + 1)}>{i + 1}</a></td><td><span className={'sev sev-' + severityOf(f.severity)}>{SEV_LABEL[severityOf(f.severity)]}</span></td><td>{f.title}</td><td>{f.target}</td></tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {r.chains && r.chains.length > 0 && (
        <section className="page">
          <h2>Attack chains</h2>
          <p className="muted">Findings that together make one larger attack, step by step in the order an attacker would take them.</p>
          {r.chains.map((c) => (
            <article key={c.id} className={'finding chain ' + severityOf(c.severity)}>
              <header>
                <span className={'sev sev-' + severityOf(c.severity)}>{SEV_LABEL[severityOf(c.severity)]}</span> <span className="muted">{c.confidence}% confidence</span>
                <h3>{c.title}</h3>
              </header>
              <div className="body">
                <p>{c.story}</p>
                {c.impact && <Part name="Impact"><p>{c.impact}</p></Part>}
                <Part name="Steps">
                  <ol className="path">
                    {c.steps.map((st, i) => {
                      const f = proven.find((x) => x.id === st.finding);
                      const n = f ? numbers.get(f) : undefined;
                      return (
                        <li key={i}>
                          {n ? <a href={'#f' + n}>#{n} {f!.title}</a> : <span>{st.title ?? st.finding}</span>}
                          {st.note ? <> · {st.note}</> : null}
                        </li>
                      );
                    })}
                  </ol>
                </Part>
              </div>
            </article>
          ))}
        </section>
      )}

      {r.code && r.code.files.length > 0 && (
        <section className="page">
          <h2>Code review: issues by file</h2>
          <p className="muted">Each issue with the lines around it; the line itself is marked. Fixes are suggestions unless listed under Patches applied.</p>
          <CodeFiles code={r.code} numbers={numbers} />
        </section>
      )}

      {r.code && r.code.patches.length > 0 && (
        <section className="page">
          <h2>Patches applied</h2>
          <p className="muted">Every change this run made to the code, as a diff. Each was kept before and after, so it can be undone.</p>
          <PatchList patches={r.code.patches} />
        </section>
      )}

      {otherFindings.length > 0 && (
        <section className="page">
          <h2>{r.code && r.code.files.length > 0 ? 'Other findings' : 'Findings'}</h2>
          {otherFindings.map((f) => <FindingCard key={f.id ?? numbers.get(f)} f={f} n={numbers.get(f) ?? 0} />)}
        </section>
      )}

      {r.narrative && (
        <section className="page">
          <h2>The agents' write-up</h2>
          <div className="md"><Markdown source={r.narrative} /></div>
        </section>
      )}

      {r.shots.length > 0 && (
        <section className="page">
          <h2>Screenshots</h2>
          <div className="shots">
            {r.shots.map((s, i) => (
              <figure key={i}><img src={s.dataUrl} alt={s.caption} /><figcaption><b>{s.caption}</b>{s.goal ? ` · ${s.goal}` : ''}</figcaption></figure>
            ))}
          </div>
        </section>
      )}

      {(unproven.length > 0 || r.info.length > 0) && (
        <section className="sheet">
          {unproven.length > 0 && (
            <>
              <h2>Not proven (not counted)</h2>
              <p className="muted">No quote from the run's own output or captured traffic backs these. Retest before acting on them.</p>
              <table><tbody>{unproven.map((f, i) => <tr key={f.id ?? i}><td style={{ width: '16%' }}>{SEV_LABEL[severityOf(f.severity)]}</td><td>{f.title}</td><td>{f.target}</td></tr>)}</tbody></table>
            </>
          )}
          {r.info.length > 0 && (
            <>
              <h2 style={{ marginTop: 18 }}>Information</h2>
              <table><tbody>{r.info.map((f, i) => <tr key={f.id ?? i}><td style={{ width: '40%' }}>{f.title}</td><td>{f.description ?? f.evidence ?? ''}</td></tr>)}</tbody></table>
            </>
          )}
        </section>
      )}
    </div>
  );
}

/** The report as one HTML document. */
export function reportHtml(r: ReportInput): string {
  const body = renderToStaticMarkup(<Doc r={r} />);
  const title = `CN Security report — ${r.title || r.target}`.replace(/[<>&"]/g, '');
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${title}</title><style>${CSS}</style></head><body>${body}</body></html>`;
}

const fileName = (r: ReportInput, ext: string) =>
  `cn-security-report-${(r.title || r.target).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 50) || 'run'}.${ext}`;

/** Save the report: an HTML file, or a window of its own that opens the print
 * dialog (Save as PDF). The window opens at once (a pop-up opened after waiting
 * is blocked), says it's preparing, and loads the document once the cover has
 * been reviewed. */
export async function saveReport(prepare: () => Promise<ReportInput>, as: 'html' | 'pdf'): Promise<boolean> {
  const w = as === 'pdf' ? window.open('', '_blank') : null;
  if (as === 'pdf') {
    if (!w) return false;
    w.document.title = 'CN Security';
    w.document.body.textContent = 'Preparing the report…';
  }
  const r = await prepare();
  const url = URL.createObjectURL(new Blob([reportHtml(r)], { type: 'text/html' }));
  if (as === 'html') {
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName(r, 'html');
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    return true;
  }
  w!.location.href = url;
  // Print once it has loaded (the page itself runs no script).
  const started = Date.now();
  const wait = window.setInterval(() => {
    try {
      if (w!.closed || Date.now() - started > 20_000) { window.clearInterval(wait); return; }
      if (w!.location.href === url && w!.document.readyState === 'complete') {
        window.clearInterval(wait);
        w!.document.title = fileName(r, 'pdf').replace(/\.pdf$/, '');
        w!.focus();
        w!.print();
        window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
      }
    } catch { /* not loaded yet */ }
  }, 200);
  return true;
}
