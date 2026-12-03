import { useEffect, useMemo, useRef, useState } from 'react';
import { api } from '../api/client';
import type { Chain, ChainStep } from '../api/types';
import { severityOf } from '../lib/format';
import { t } from '../lib/i18n';
import { go, paths } from '../lib/routes';
import { codeSpot } from './session/ReviewTab';
import { projectPath, FindingPath } from './FindingPath';
import { Icon } from './Icon';
import { SevMark } from './SevMark';
import { SkeletonLines } from './Skeleton';

/** Lines of context around each highlighted line in the file view. */
const CONTEXT = 2;

/** Where each step of a chain touches the code: file → line → the steps there. */
function codeOf(chain: Chain, project: string): Map<string, Map<number, number[]>> {
  const files = new Map<string, Map<number, number[]>>();
  const mark = (file: string, line: number, step: number) => {
    const f = projectPath(file, project);
    if (!files.has(f)) files.set(f, new Map());
    const lines = files.get(f)!;
    lines.set(line, [...new Set([...(lines.get(line) ?? []), step])]);
  };
  chain.steps.forEach((s, i) => {
    if (s.path?.length) s.path.forEach((p) => mark(p.file, p.line, i));
    else {
      const at = codeSpot(s.target);
      if (at?.line) mark(at.path, at.line, i);
    }
  });
  return files;
}

/** A step's colour, by its place in the chain (8, then they repeat). */
const stepClass = (i: number) => 'step-c' + (i % 8);

function StepDot({ i, title }: { i: number; title?: string }) {
  return <span className={'step-dot ' + stepClass(i)} title={title}>{i + 1}</span>;
}

/** The project's vulnerability chains: findings that together make one larger
 * attack, every step, the files it touches and the exact lines. */
export function ChainExplorer({ project }: { project: string }) {
  const [chains, setChains] = useState<Chain[] | null>(null);
  const [error, setError] = useState('');
  const [at, setAt] = useState(0);
  useEffect(() => {
    setChains(null);
    api.chains(project).then(setChains, (e) => { setChains([]); setError((e as Error).message); });
  }, [project]);

  if (chains === null) return <SkeletonLines rows={6} label={t('projects.loading')} />;
  if (error) return <div className="notice">{error}</div>;
  if (chains.length === 0) {
    return (
      <div className="panel triage-done">
        <Icon name="graph" size={22} />
        <strong>{t('chain.noneTitle')}</strong>
        <p>{t('chain.noneBody')}</p>
      </div>
    );
  }
  const chain = chains[Math.min(at, chains.length - 1)];
  return (
    <div className="chains fit-body">
      <ol className="panel chain-list" aria-label={t('chain.title')}>
        <li className="chain-list-head">{t(chains.length === 1 ? 'chain.countOne' : 'chain.count', { n: chains.length })}</li>
        {chains.map((c, i) => {
          const files = codeOf(c, project).size;
          return (
            <li key={c.id}>
              <button type="button" className="chain-item" aria-current={i === at ? 'true' : undefined} onClick={() => setAt(i)}>
                <SevMark severity={c.severity} />
                <span className="row-text">
                  <span className="row-title">{c.title}</span>
                  <small>
                    <span className="chain-dots">{c.steps.map((_, k) => <i key={k} className={stepClass(k)} />)}</span>
                    {t('chain.line', { steps: c.steps.length, files, confidence: c.confidence })}
                  </small>
                </span>
              </button>
            </li>
          );
        })}
      </ol>
      <ChainDetail key={chain.id} chain={chain} project={project} />
    </div>
  );
}

function ChainDetail({ chain, project }: { chain: Chain; project: string }) {
  const files = useMemo(() => codeOf(chain, project), [chain, project]);
  const fileNames = [...files.keys()];
  const [view, setView] = useState<'code' | 'steps'>(fileNames.length ? 'code' : 'steps');
  const [only, setOnly] = useState<number | null>(null);
  const [file, setFile] = useState(fileNames[0] ?? '');
  const sev = severityOf(chain.severity);
  const total = [...files.values()].reduce((n, m) => n + m.size, 0);

  return (
    <article className="panel chain-detail">
      <header className="chain-head">
        <h2><SevMark severity={sev} />{chain.title}</h2>
        <span className={'chip sm sev-chip ' + sev}>{t(`findings.sev.${sev}` as Parameters<typeof t>[0])}</span>
        <span className="chip sm">{t('chain.confidence', { n: chain.confidence })}</span>
      </header>
      <p className="chain-story">{chain.story}</p>
      {chain.impact && <p className="chain-impact"><Icon name="flag" size={14} />{chain.impact}</p>}

      <div className="chain-steps" role="group" aria-label={t('chain.steps')}>
        <button type="button" className="chain-step-chip" aria-pressed={only === null} onClick={() => setOnly(null)}>{t('chain.allSteps')}</button>
        {chain.steps.map((s, i) => (
          <span key={i} className="chain-step-wrap">
            <button type="button" className="chain-step-chip" aria-pressed={only === i} title={s.note ?? s.title}
                    onClick={() => setOnly(only === i ? null : i)}>
              <StepDot i={i} /><span className="nm">{s.title ?? s.finding}</span>
            </button>
            {i < chain.steps.length - 1 && <Icon name="arrow" size={11} />}
          </span>
        ))}
      </div>

      <nav className="page-tabs chain-views">
        <a href="#" aria-current={view === 'code' ? 'page' : undefined} onClick={(e) => { e.preventDefault(); setView('code'); }}>
          {t('chain.code')}<span className="tab-n">{fileNames.length}</span>
        </a>
        <a href="#" aria-current={view === 'steps' ? 'page' : undefined} onClick={(e) => { e.preventDefault(); setView('steps'); }}>
          {t('chain.flow')}<span className="tab-n">{chain.steps.length}</span>
        </a>
        <span className="spacer" />
        {view === 'code' && fileNames.length > 0 && <span className="hint">{t('chain.codeLine', { files: fileNames.length, lines: total })}</span>}
      </nav>

      {view === 'code' && (fileNames.length === 0 ? <p className="panel-empty">{t('chain.noCode')}</p> : (
        <div className="chain-code">
          <ul className="chain-files">
            {fileNames.map((f) => {
              const lines = files.get(f)!;
              const steps = [...new Set([...lines.values()].flat())].sort((a, b) => a - b);
              return (
                <li key={f}>
                  <button type="button" className="chain-file" aria-current={f === file ? 'true' : undefined} onClick={() => setFile(f)}>
                    <span className="nm">{f.split('/').pop()}</span>
                    <small>{f.includes('/') ? f.slice(0, f.lastIndexOf('/')) : '/'}</small>
                    <span className="chain-dots">{steps.map((k) => <i key={k} className={stepClass(k)} />)}</span>
                    <small className="ln">{t('chain.linesN', { n: lines.size })}</small>
                  </button>
                </li>
              );
            })}
          </ul>
          {file && <ChainFile project={project} file={file} marks={files.get(file)!} only={only} />}
        </div>
      ))}

      {view === 'steps' && (
        <ol className="chain-flow">
          {chain.steps.map((s, i) => <FlowStep key={i} i={i} s={s} project={project} />)}
        </ol>
      )}
    </article>
  );
}

function FlowStep({ i, s, project }: { i: number; s: ChainStep; project: string }) {
  return (
    <li className="chain-flow-step">
      <StepDot i={i} />
      <div className="chain-flow-body">
        <p className="chain-flow-title">
          {s.severity && <SevMark severity={s.severity} />}
          <b>{s.title ?? t('chain.missing', { id: s.finding })}</b>
          <span className="muted">{s.finding}</span>
          <button type="button" className="link-btn" onClick={() => go(paths.projectTab(project, 'findings'))}>{t('triage.open')}</button>
        </p>
        {s.note && <p className="chain-flow-note">{s.note}</p>}
        {s.path && s.path.length > 0 && <FindingPath project={project} path={s.path} />}
      </div>
    </li>
  );
}

/** One file of the chain: the marked lines with a little context, each with
 * the steps that touch it; next and previous marked line. */
function ChainFile({ project, file, marks, only }: { project: string; file: string; marks: Map<number, number[]>; only: number | null }) {
  const [lines, setLines] = useState<string[] | 'missing' | null>(null);
  const [cursor, setCursor] = useState(0);
  useEffect(() => {
    setLines(null);
    setCursor(0);
    api.file(project, file).then((b) => setLines(b.binary ? 'missing' : b.content.split('\n')), () => setLines('missing'));
  }, [project, file]);

  const marked = [...marks.entries()].filter(([, steps]) => only === null || steps.includes(only)).map(([n]) => n).sort((a, b) => a - b);
  // Bring the current marked line into view inside the code box only: the page stays put.
  const boxRef = useRef<HTMLPreElement>(null);
  useEffect(() => {
    const n = marked[cursor];
    const box = boxRef.current;
    const line = n ? document.getElementById(`cl-${n}`) : null;
    if (box && line) box.scrollTo({ top: line.offsetTop - box.clientHeight / 2, behavior: 'smooth' });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [cursor, only, lines]);

  if (lines === null) return <div className="chain-file-view"><SkeletonLines rows={6} /></div>;
  if (lines === 'missing') return <div className="chain-file-view"><p className="fpath-missing">{t('path.noFile')}</p></div>;
  // The marked lines and their context, in runs; gaps between runs shown as one line.
  const keep = new Set<number>();
  for (const n of marked) for (let k = n - CONTEXT; k <= n + CONTEXT; k++) if (k >= 1 && k <= lines.length) keep.add(k);
  const shown = [...keep].sort((a, b) => a - b);
  return (
    <div className="chain-file-view">
      <div className="chain-file-bar">
        <code>{file}</code>
        <span className="spacer" />
        <span className="hint">{marked.length ? t('chain.nOfM', { n: Math.min(cursor + 1, marked.length), m: marked.length }) : t('chain.noLines')}</span>
        <button type="button" className="icon-btn xs" aria-label={t('chain.prev')} disabled={cursor <= 0} onClick={() => setCursor((c) => c - 1)}><Icon name="up" size={13} /></button>
        <button type="button" className="icon-btn xs" aria-label={t('chain.next')} disabled={cursor >= marked.length - 1} onClick={() => setCursor((c) => c + 1)}><Icon name="down" size={13} /></button>
      </div>
      <pre className="chain-lines" ref={boxRef}>
        {shown.map((n, k) => {
          const steps = marks.get(n)?.filter((s) => only === null || s === only) ?? [];
          const gap = k > 0 && n - shown[k - 1] > 1;
          return (
            <span key={n}>
              {gap && <span className="chain-gap">⋯{'\n'}</span>}
              <span id={`cl-${n}`} className={'chain-line' + (steps.length ? ' on' : '') + (marked[cursor] === n ? ' cur' : '')}>
                <span className="chain-marks">{steps.map((s) => <StepDot key={s} i={s} />)}</span>
                <span className="fpath-n">{n}</span>{lines[n - 1] || ' '}{'\n'}
              </span>
            </span>
          );
        })}
      </pre>
    </div>
  );
}
