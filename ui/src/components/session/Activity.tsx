import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { describeAction, describeFinding, joinItems, type ViewData } from '../../lib/viewdata';
import { Picker } from '../Picker';
import { FileRef, parseFileRef } from '../FileRef';
import { ReconBoard } from '../ReconBoard';
import type { CardAnswer, Finding, ProjectAssets, Turn } from '../../api/types';
import { CATEGORIES, toolName, type Category } from '../../lib/categories';
import { ago, duration, pretty } from '../../lib/format';
import { t } from '../../lib/i18n';
import { STATUS } from '../../lib/modes';
import { summarizeSteps } from '../../lib/stepSummary';
import { agentProse, openAsks, stageOf, type Action, type Goal, type Item, type MissionStore, type Stage } from '../../state/mission';
import { Icon } from '../Icon';
import { Markdown } from '../Markdown';
import { ActionBody, titleOf } from '../mission/Explorer';
import { Screenshot } from '../viewers';
import { AskCard } from './AskCard';
import { api } from '../../api/client';
import type { RunWhy, Usage } from '../../api/types';
import { tokensText } from '../UsageTab';
import { RecordRow } from '../Diagnostics';
import { SkeletonLines } from '../Skeleton';
import { SkeletonThread } from '../Skeleton';

const stepsText = (n: number) => t(n === 1 ? 'session.stepOne' : 'session.stepOther', { n });

/** "3 steps · 1 failed · 12K tokens": how a finished run is summed up. */
function endSummary(actions: Action[], u: Usage | undefined): string {
  const bits = [stepsText(actions.length)];
  const bad = actions.filter((x) => x.state === 'bad').length;
  if (bad) bits.push(t('session.nFailed', { n: bad }));
  if (u) {
    bits.push(t('session.tokensCount', { n: tokensText(u.input_tokens + u.output_tokens) }));
    if (u.failovers) bits.push(t('session.movedBackup', { n: u.failovers }));
  }
  return bits.join(' · ');
}

/** Within this many pixels of the bottom counts as "at the bottom". */
const BOTTOM_ZONE = 32;
const TEXT_FOLD = 4000;

type Filter = 'all' | 'failed' | 'shots' | Category;

/** Seconds since the epoch, ticking once a second while `live`. */
function useNow(live: boolean) {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    if (!live) return;
    const t = window.setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => window.clearInterval(t);
  }, [live]);
  return now;
}

function AgentText({ text }: { text: string }) {
  const [open, setOpen] = useState(false);
  const prose = agentProse(text);
  if (!prose) return null;
  const folded = !open && prose.length > TEXT_FOLD;
  return (
    <div className="t-agent">
      <Markdown source={folded ? '…' + prose.slice(-TEXT_FOLD) : prose} />
      {prose.length > TEXT_FOLD && (
        <button type="button" className="link-btn" onClick={() => setOpen((v) => !v)}>{open ? t('session.showLess') : t('session.showAll')}</button>
      )}
    </div>
  );
}

/** The project file a step read or changed, when it names one. */
function fileOf(a: Action): string | null {
  if (a.detail?.kind === 'diff' || a.detail?.kind === 'file') return a.detail.path;
  if (/^(FileRead|FileEdit|FileWrite|Edit|Write|Read|View)$/i.test(a.name) && a.target) return parseFileRef(a.target)?.path ?? null;
  return null;
}

function StepRow({ a, open, onToggle }: { a: Action; open: boolean; onToggle: () => void }) {
  // The tool's name only when the title doesn't already say it ("Fetch page · Fetch page").
  const tool = toolName(a.name);
  const sub = [tool === titleOf(a) ? '' : tool, a.label && a.target ? a.target : '', duration(a.elapsedMs)].filter(Boolean).join(' · ');
  return (
    <div className={'t-step ' + a.state + (open ? ' open' : '') + (fileOf(a) ? ' has-file' : '')} data-ask={titleOf(a)} data-ask-data={describeAction(a)}>
      <button type="button" className="t-step-row" aria-expanded={open} onClick={onToggle}>
        <span className="ic"><Icon name={a.state === 'run' ? 'wait' : a.state === 'ok' ? 'ok' : 'bad'} size={12} spin={a.state === 'run'} /></span>
        <span className="t">{titleOf(a)}</span>
        <span className="s">{sub}</span>
        {(a.added > 0 || a.removed > 0) && (
          <span className="lines"><span className="add-t">+{a.added}</span> <span className="bad-t">−{a.removed}</span></span>
        )}
        <Icon name={open ? 'down' : 'chevron'} size={13} />
      </button>
      {fileOf(a) && (
        <span className="t-step-file">
          <FileRef path={fileOf(a)!} line={null}><Icon name="code" size={11} />{t('files.open')}</FileRef>
        </span>
      )}
      {open && <div className="t-step-body"><ActionBody a={a} /></div>}
    </div>
  );
}

function StepGroup({ run, actions, opened, toggle }: {
  run: string;
  actions: Action[];
  opened: Set<string>;
  toggle: (key: string) => void;
}) {
  const key = `${run}:g${actions[0].id}`;
  if (actions.length === 1) {
    const k = `${run}:${actions[0].id}`;
    return <StepRow a={actions[0]} open={opened.has(k)} onToggle={() => toggle(k)} />;
  }
  const open = opened.has(key);
  const failed = actions.filter((a) => a.state === 'bad').length;
  const live = actions.some((a) => a.state === 'run');
  const added = actions.reduce((n, a) => n + a.added, 0);
  const removed = actions.reduce((n, a) => n + a.removed, 0);
  // Pictures stay in sight even while their group is folded.
  const shots = open ? [] : actions.filter((a) => a.detail?.kind === 'image');
  return (
    <div className={'t-group' + (open ? ' open' : '')}>
      <button type="button" className="t-group-head" aria-expanded={open} onClick={() => toggle(key)}>
        <span className={'ic ' + (live ? 'run' : failed ? 'bad' : 'ok')}>
          <Icon name={live ? 'wait' : failed ? 'bad' : 'ok'} size={12} spin={live} />
        </span>
        <span className="t">{summarizeSteps(actions)}</span>
        {failed > 0 && <span className="bad-t s">{t('session.nFailed', { n: failed })}</span>}
        {(added > 0 || removed > 0) && (
          <span className="lines"><span className="add-t">+{added}</span> <span className="bad-t">−{removed}</span></span>
        )}
        <Icon name={open ? 'down' : 'chevron'} size={13} />
      </button>
      {open && (
        <div className="t-group-body">
          {actions.map((a) => {
            const k = `${run}:${a.id}`;
            return <StepRow key={a.id} a={a} open={opened.has(k)} onToggle={() => toggle(k)} />;
          })}
        </div>
      )}
      {shots.map((a) => a.detail?.kind === 'image' && (
        <div key={a.id} className="t-shot"><Screenshot src={a.detail.data_url} alt={a.detail.alt} /></div>
      ))}
    </div>
  );
}

/** A run's timeline as blocks: consecutive steps fold into one group. */
function blocks(items: Item[]): Array<Item | { kind: 'steps'; id: number; actions: Action[] }> {
  const out: Array<Item | { kind: 'steps'; id: number; actions: Action[] }> = [];
  for (const it of items) {
    if (it.kind === 'action') {
      const last = out[out.length - 1];
      if (last?.kind === 'steps') last.actions.push(it.action);
      else out.push({ kind: 'steps', id: it.id, actions: [it.action] });
    } else if (it.kind === 'text' && !agentProse(it.text)) {
      // Machine-only text (a plan block, a tool call) doesn't split the steps around it.
      continue;
    } else out.push(it);
  }
  return out;
}

/** Why a run ended as it did, from the platform log. */
function WhyPanel({ project, run }: { project: string; run: string }) {
  const [why, setWhy] = useState<RunWhy | null>(null);
  const [error, setError] = useState('');
  useEffect(() => { api.runWhy(project, run).then(setWhy, (e) => setError((e as Error).message)); }, [project, run]);
  if (error) return <div className="notice">{error}</div>;
  if (!why) return <SkeletonLines rows={3} label={t('session.findingWhy')} />;
  return (
    <div className="t-why">
      <ul>{why.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>
      {why.problems.length > 0 && (
        <details>
          <summary className="hint">{t('session.logRecorded', { n: why.problems.length })}</summary>
          <div className="dg-list">{why.problems.map((r, i) => <RecordRow key={i} r={r} />)}</div>
        </details>
      )}
    </div>
  );
}

/** The live line at the end of a running run: what it is doing now, and for how long. */
function LiveRow({ store, turn, now }: { store: MissionStore; turn: Turn; now: number }) {
  const s = store.state;
  const doing = [...s.actions].reverse().find((a) => a.state === 'run');
  const goal = s.goals.find((g) => g.status === 'run');
  const total = Math.max(s.total, s.goals.length);
  const text = s.stopping ? t('session.stoppingDots')
    : doing ? titleOf(doing)
    : s.live && !/^(Working|Waiting)/.test(s.live) ? s.live
    : s.phase === 'plan' || !s.phase ? t('session.planningWork') : t('session.thinking');
  const meta = [
    s.phase ? pretty(s.phase) : '',
    goal ? t('session.goalOf', { n: s.goals.indexOf(goal) + 1, total }) : '',
    duration(Math.max(0, now - turn.created) * 1000) || '0s',
  ].filter(Boolean).join(' · ');
  return (
    <div className="t-live" role="status" aria-live="polite">
      <span className="orb" aria-hidden="true" />
      <span className="t">{text}</span>
      <span className="s">{meta}</span>
    </div>
  );
}

/** Every screenshot the agents took: a grid, each with its step and goal;
 * one opens large, and the arrow keys move through them. */
function ShotGallery({ items }: { items: Action[] }) {
  const [open, setOpen] = useState<number | null>(null);
  const shots = items.filter((a) => a.detail?.kind === 'image');
  useEffect(() => {
    if (open == null) return;
    const key = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(null);
      if (e.key === 'ArrowRight') setOpen((i) => (i == null ? i : Math.min(shots.length - 1, i + 1)));
      if (e.key === 'ArrowLeft') setOpen((i) => (i == null ? i : Math.max(0, i - 1)));
    };
    window.addEventListener('keydown', key);
    return () => window.removeEventListener('keydown', key);
  }, [open, shots.length]);
  const big = open != null ? shots[open] : null;
  return (
    <>
      <div className="shot-grid">
        {shots.map((a, i) => a.detail?.kind === 'image' && (
          <button key={a.id} type="button" className="shot-card" onClick={() => setOpen(i)}>
            <Screenshot src={a.detail.data_url} alt={a.detail.alt} />
            <span className="shot-cap">{a.label || a.detail.alt || toolName(a.name)}</span>
            {a.goal && <span className="shot-goal hint">{a.goal}</span>}
          </button>
        ))}
      </div>
      {big && big.detail?.kind === 'image' && (
        <div className="shot-light" role="dialog" aria-label={t('shots.filter')} onClick={() => setOpen(null)}>
          <figure onClick={(e) => e.stopPropagation()}>
            <Screenshot src={big.detail.data_url} alt={big.detail.alt} />
            <figcaption>
              <span>{big.label || big.detail.alt}</span>
              <span className="hint">{t('shots.nOf', { n: (open ?? 0) + 1, total: shots.length })}</span>
              <button type="button" className="icon-btn" aria-label={t('helper.dismiss')} onClick={() => setOpen(null)}><Icon name="close" size={14} /></button>
            </figcaption>
          </figure>
        </div>
      )}
    </>
  );
}

const STAGES: Stage[] = ['recon', 'research', 'test', 'report', 'other'];

/** Steps in order, under the goal they ran for. */
function groupByGoal<T extends { a: Action }>(rows: T[]): Array<[string, T[]]> {
  const out: Array<[string, T[]]> = [];
  for (const r of rows) {
    const last = out[out.length - 1];
    if (last && last[0] === r.a.goal) last[1].push(r);
    else out.push([r.a.goal, [r]]);
  }
  return out;
}

/** What a stage found: for recon the hosts, services and technologies; for
 * every stage its goals and the findings it recorded. */
function StageFound({ stage, goals, findings, assets, allFindings, root, live }: {
  stage: Stage; goals: Goal[]; findings: Finding[]; assets: ProjectAssets | null; allFindings: Finding[]; root: string; live: boolean;
}) {
  const [open, setOpen] = useState(true);
  const name = t(`stage.${stage}`);
  const recon = stage === 'recon' && assets && assets.total > 0;
  const empty = !recon && goals.length === 0 && findings.length === 0;
  return (
    <section className="stage-found">
      <button type="button" className="stage-found-head" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
        <Icon name={open ? 'down' : 'chevron'} size={13} />
        <strong>{t('stage.found', { stage: name })}</strong>
        <span className="hint">{[goals.length ? t('stage.nGoals', { n: goals.length }) : '', findings.length ? t('stage.nFindings', { n: findings.length }) : '', recon ? t('stage.nAssets', { n: assets!.total }) : ''].filter(Boolean).join(' · ')}</span>
      </button>
      {open && (
        <div className="stage-found-body">
          {empty && <p className="hint">{t('stage.nothing')}</p>}
          {goals.length > 0 && (
            <ul className="stage-goals">
              {goals.map((g, i) => (
                <li key={g.id || i}><Icon name={g.status === 'ok' ? 'ok' : g.status === 'bad' ? 'bad' : 'wait'} size={12} spin={g.status === 'run'} />{g.title}</li>
              ))}
            </ul>
          )}
          {findings.length > 0 && (
            <ul className="stage-findings">
              {findings.map((f, i) => (
                <li key={f.id ?? i}><span className={'sev-dot sev-' + (f.severity ?? 'info')} />{f.title}{f.target ? <span className="hint"> · {f.target}</span> : null}</li>
              ))}
            </ul>
          )}
          {recon && <ReconBoard data={assets} findings={allFindings} root={root} live={live} />}
        </div>
      )}
    </section>
  );
}

export function Activity({ project, turns, storeOf, running, onAnswer, onReport, onResume, usageOf, onView, assets = null, findings = [], root = '' }: {
  project: string;
  turns: Turn[];
  storeOf: (run: string) => MissionStore | undefined;
  /** The latest run is still going. */
  running: boolean;
  onAnswer: (run: string, card: string, body: CardAnswer) => Promise<void>;
  /** Unused since the goals count lives in the header's Session button only. */
  onShowPlan?: () => void;
  onReport: (run: string) => void;
  /** Carry on the last run where it stopped (paused or cut off). */
  onResume?: () => void;
  /** A finished run's model use, when it was counted. */
  usageOf?: (run: string) => Usage | undefined;
  /** The steps a filter or search shows, for questions about them. */
  onView?: (view: ViewData | null) => void;
  /** What the project's recon found, and its findings: shown with their stage. */
  assets?: ProjectAssets | null;
  findings?: Finding[];
  root?: string;
}) {
  const [stage, setStage] = useState<Stage | 'all'>('all');
  const [filter, setFilter] = useState<Filter>('all');
  // Text that narrows the steps (a URL, a command, a file).
  const [find, setFind] = useState('');
  const [opened, setOpened] = useState<Set<string>>(new Set());
  const [following, setFollowing] = useState(true);
  const [whyOpen, setWhyOpen] = useState<Set<string>>(new Set());
  const scroller = useRef<HTMLDivElement>(null);
  const column = useRef<HTMLDivElement>(null);
  const followingRef = useRef(true);
  followingRef.current = following;
  const now = useNow(running);
  const toggle = (key: string) => setOpened((prev) => {
    const next = new Set(prev);
    if (next.has(key)) next.delete(key); else next.add(key);
    return next;
  });

  const last = turns[turns.length - 1];
  const lastStore = last ? storeOf(last.run) : undefined;
  const ls = lastStore?.state;
  const waiting = openAsks(ls).length;
  const grow = turns.reduce((n, t) => {
    const s = storeOf(t.run)?.state;
    const tail = s?.timeline[s.timeline.length - 1];
    return n + (s?.timeline.length ?? 0) + (tail?.kind === 'text' ? tail.text.length : 0);
  }, 0) + (ls?.actions.filter((a) => a.state === 'run').length ?? 0);

  const toBottom = () => { const el = scroller.current; if (el) el.scrollTop = el.scrollHeight; };
  useLayoutEffect(() => { if (following) toBottom(); }, [grow, following, filter]);
  useEffect(() => { if (waiting > 0) setFollowing(true); }, [waiting]);
  // Content also grows without a new event (a screenshot finishing loading):
  // while following, stay at the bottom whenever the column changes size.
  useEffect(() => {
    const el = column.current;
    if (!el) return;
    const ro = new ResizeObserver(() => { if (followingRef.current) toBottom(); });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const onScroll = () => {
    const el = scroller.current;
    if (el) setFollowing(el.scrollHeight - el.scrollTop - el.clientHeight <= BOTTOM_ZONE);
  };

  const all = useMemo(() => turns.flatMap((t) => (storeOf(t.run)?.state.actions ?? []).map((a) => ({ run: t.run, a }))),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [turns, storeOf, grow]);
  const failed = all.filter(({ a }) => a.state === 'bad').length;
  const cats = (Object.keys(CATEGORIES) as Category[])
    .map((c) => [c, all.filter(({ a }) => a.category === c).length] as const)
    .filter(([c, n]) => n > 0 && c !== 'other');
  // Every screenshot the agents took, in one place.
  const shotCount = all.filter(({ a }) => a.detail?.kind === 'image').length;
  const shownFilter: Filter = (filter === 'failed' && !failed) || (filter === 'shots' && !shotCount) ? 'all' : filter;


  const renderTurn = (turn: Turn, i: number): ReactNode => {
    const store = storeOf(turn.run);
    const s = store?.state;
    const status = s?.outcome ?? turn.status;
    const isLive = running && turn === last;
    return (
      <section key={turn.run} className="t-turn" aria-label={t('session.runN', { n: i + 1 })}>
        <div className="t-you">
          <span className="hint">{t('session.youRun', { n: i + 1, ago: ago(turn.created) })}</span>
          <p>{turn.request || t('session.generalAssessment')}</p>
        </div>
        {!s && <SkeletonThread label={t('session.loadingRun')} />}
        {s && blocks(s.timeline).map((b) => {
          switch (b.kind) {
            case 'steps': return <StepGroup key={b.id} run={turn.run} actions={b.actions} opened={opened} toggle={toggle} />;
            case 'text': return <AgentText key={b.id} text={b.text} />;
            case 'goal': return (
              <div key={b.id} className="t-goal"><span>{t('session.goalOf', { n: b.index + 1, total: Math.max(b.total, s.total) })}</span><b>{b.title}</b></div>
            );
            case 'note': return (
              <div key={b.id} className={'t-note ' + b.tone}>
                <Icon name={b.tone === 'bad' ? 'bad' : b.tone === 'agent' ? 'agent' : b.tone === 'warn' ? 'refresh' : 'info'} size={12} />
                <span>{b.text}{b.detail ? ` · ${b.detail}` : ''}</span>
              </div>
            );
            case 'ask': return <AskCard key={b.id} ask={b.ask} onAnswer={(body) => onAnswer(turn.run, b.ask.id, body)} />;
            case 'you': return (
              <div key={b.id} className="t-you note">
                <span className="hint">{t('session.yourNote')}</span>
                <p>{b.text}</p>
              </div>
            );
            case 'aside': return (
              <div key={b.id} className="t-aside">
                <div className="t-you"><span className="hint">{t(b.noted ? 'session.youSaidNoted' : 'session.youAsked')}</span><p>{b.question}</p></div>
                <div className="t-aside-a"><span className="hint">{t('session.answerFrom')}</span><AgentText text={b.answer} /></div>
              </div>
            );
            default: return null;
          }
        })}
        {isLive && store && <LiveRow store={store} turn={turn} now={now} />}
        {!isLive && status !== 'running' && !(status === 'done' && s?.answered) && (
          <div className="t-end">
            <span className={'pill sm ' + STATUS[status].pill}><span className="dot" />{STATUS[status].label}</span>
            {s && <span className="hint">{endSummary(s.actions, usageOf?.(turn.run))}</span>}
            {status === 'done' && <button type="button" className="link-btn" onClick={() => onReport(turn.run)}>{t('session.readReport')}</button>}
            {(status === 'paused' || status === 'interrupted') && onResume && turn.run === turns[turns.length - 1]?.run && (
              <button type="button" className="btn small" onClick={onResume}
                      title={t('session.resumeTitle')}>
                <Icon name="refresh" size={13} />{t('session.resume')}
              </button>
            )}
            {status !== 'done' && (
              <button type="button" className="link-btn" aria-expanded={whyOpen.has(turn.run)}
                      onClick={() => setWhyOpen((p) => { const n = new Set(p); if (n.has(turn.run)) n.delete(turn.run); else n.add(turn.run); return n; })}>
                {t('session.why')}
              </button>
            )}
          </div>
        )}
        {!isLive && whyOpen.has(turn.run) && <WhyPanel project={project} run={turn.run} />}
      </section>
    );
  };

  // Stages: what the agents did in recon, research, testing; picked, the steps
  // of that stage show grouped by goal, under what the stage found.
  // Recon stays reachable when the project has recon results but no step was tagged with it.
  const stageCounts = STAGES.map((st) => [st, all.filter(({ a }) => a.stage === st).length] as const)
    .filter(([st, n]) => n > 0 || (st === 'recon' && (assets?.total ?? 0) > 0));
  const shownStage: Stage | 'all' = stage !== 'all' && !stageCounts.some(([st]) => st === stage) ? 'all' : stage;
  const stageGoals: Goal[] = shownStage === 'all' ? [] : turns.flatMap((tn) => (storeOf(tn.run)?.state.goals ?? []).filter((g) => g.stage === shownStage));
  const stageFindings = shownStage === 'all' ? [] : findings.filter((f) => stageOf((f as { agent?: string }).agent, '') === shownStage);
  const words = find.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const matches = (a: (typeof all)[number]['a']) => words.every((w) => `${a.name} ${a.label} ${a.target} ${a.goal} ${a.tail.join(' ')}`.toLowerCase().includes(w));
  const flat = shownFilter !== 'all' || words.length > 0 || shownStage !== 'all';
  const filtered = !flat ? [] : all.filter(({ a }) => (shownFilter === 'all' || (shownFilter === 'failed' ? a.state === 'bad' : shownFilter === 'shots' ? a.detail?.kind === 'image' : a.category === shownFilter))
    && (shownStage === 'all' || a.stage === shownStage) && matches(a));

  // What a question asked here is about: the steps the filter shows.
  const viewKey = flat ? `${shownStage}|${shownFilter}|${find}|${stageFindings.length}|${filtered.map(({ run, a }) => `${run}:${a.id}:${a.rev}`).join(',')}` : '';
  useEffect(() => {
    if (!onView) return;
    if (!flat || (filtered.length === 0 && shownStage === 'all')) { onView(null); return; }
    const name = shownFilter === 'failed' ? t('session.failedFilter') : shownFilter === 'shots' ? t('shots.filter') : shownFilter === 'all' ? t('session.everything') : CATEGORIES[shownFilter].name;
    const stageName = shownStage === 'all' ? '' : ` · ${t(`stage.${shownStage}`)}`;
    const label = `${t('session.tabActivity')}${stageName} · ${name}${words.length ? ` · “${find.trim()}”` : ''} (${filtered.length})`;
    const found: string[] = [];
    if (shownStage === 'recon' && assets && assets.total > 0) found.push(`What recon found (assets):\n${JSON.stringify(assets.assets).slice(0, 8000)}`);
    if (stageFindings.length) found.push(`Findings recorded in this stage:\n${stageFindings.map(describeFinding).join('\n\n')}`);
    onView({ label, data: joinItems([...found, ...filtered.map(({ a }) => describeAction(a))], filtered.length + found.length) });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [viewKey]);
  useEffect(() => () => onView?.(null), [onView]);

  return (
    <div className="activity">
      <div className="act-bar">
        <div className="filters" role="group" aria-label={t('session.show')}>
          <button type="button" className="filter" aria-pressed={shownFilter === 'all'} onClick={() => setFilter('all')}>{t('session.everything')}</button>
          {failed > 0 && <button type="button" className="filter" aria-pressed={shownFilter === 'failed'} onClick={() => setFilter('failed')}><Icon name="bad" size={12} />{t('session.failedFilter')} <span className="n">{failed}</span></button>}
          {shotCount > 0 && <button type="button" className="filter" aria-pressed={shownFilter === 'shots'} onClick={() => setFilter('shots')}><Icon name="image" size={12} />{t('shots.filter')} <span className="n">{shotCount}</span></button>}
          {cats.map(([c, n]) => (
            <button key={c} type="button" className="filter" aria-pressed={shownFilter === c} onClick={() => setFilter(c)}>
              <Icon name={CATEGORIES[c].icon} size={12} />{CATEGORIES[c].name} <span className="n">{n}</span>
            </button>
          ))}
        </div>
        <span className="spacer" />
        {(stageCounts.length > 1 || stageCounts.some(([st]) => st === 'recon')) && (
          <Picker name={t('stage.name')} value={shownStage} onChange={setStage}
                  options={[{ value: 'all' as const, label: t('stage.all') }, ...stageCounts.map(([st, n]) => ({ value: st, label: n ? `${t(`stage.${st}`)} · ${n}` : t(`stage.${st}`) }))]} />
        )}
        <input type="search" className="act-find" value={find} onChange={(e) => setFind(e.target.value)}
               placeholder={t('session.findSteps')} aria-label={t('session.findSteps')} />
        {ls && <div className="act-stats"><span>{stepsText(ls.actions.length)}</span></div>}
      </div>

      <div className="act-scroll" ref={scroller} onScroll={onScroll}>
        <div className="act-col" ref={column}>
          {turns.length === 0 && <div className="empty"><strong>{t('session.noRuns')}</strong>{t('session.noRunsHint')}</div>}
          {!flat ? turns.map(renderTurn) : (
            <div className="t-flat">
              {shownStage !== 'all' && (
                <StageFound stage={shownStage} goals={stageGoals} findings={stageFindings} assets={assets} allFindings={findings} root={root} live={running} />
              )}
              {filtered.length === 0 && <p className="hint">{t('session.nothingToShow')}</p>}
              {shownFilter === 'shots' ? <ShotGallery items={filtered.map(({ a }) => a)} />
                : shownStage === 'all'
                ? filtered.map(({ run, a }) => {
                    const k = `${run}:${a.id}`;
                    return <StepRow key={k} a={a} open={opened.has(k)} onToggle={() => toggle(k)} />;
                  })
                : groupByGoal(filtered).map(([goal, rows]) => (
                    <div key={goal} className="stage-goal">
                      <div className="stage-goal-head"><Icon name="goal" size={12} /><span>{goal || t('stage.noGoal')}</span><span className="count">{rows.length}</span></div>
                      {rows.map(({ run, a }) => {
                        const k = `${run}:${a.id}`;
                        return <StepRow key={k} a={a} open={opened.has(k)} onToggle={() => toggle(k)} />;
                      })}
                    </div>
                  ))}
            </div>
          )}
        </div>
      </div>
      {!following && (
        <button type="button" className="jump-latest" onClick={() => { setFollowing(true); toBottom(); }}>
          <Icon name="down" size={13} />{t('session.jumpLatest')}
        </button>
      )}
    </div>
  );
}
