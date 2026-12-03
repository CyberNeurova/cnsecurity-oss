import type { AskOutcome, Detail, EngineEvent } from '../api/types';
import { categoryOf, shellCategory, type Category } from '../lib/categories';
import { pretty } from '../lib/format';

export const PHASES = ['plan', 'execute', 'verify', 'review', 'report'] as const;

export type Outcome = 'done' | 'paused' | 'failed' | 'interrupted';

export interface Task { id: string; title: string; state: 'run' | 'ok' | 'bad' }
export interface Goal { id: string; title: string; status: 'run' | 'ok' | 'bad' | 'wait'; tasks: Task[]; stage: Stage }

/** The stage of the work a goal belongs to. */
export type Stage = 'recon' | 'research' | 'test' | 'report' | 'other';

/** A goal's stage: from the plan's phase label, else from its title (older runs). */
export function stageOf(phase: string | undefined, title: string): Stage {
  const p = (phase ?? '').toLowerCase();
  const by = (x: string): Stage | null =>
    /recon|fingerprint|discover|enumerat|surface|map|osint|inventory/.test(x) ? 'recon'
    : /research|analy|hypothes|triage|review|plan|understand/.test(x) ? 'research'
    : /test|exploit|verif|confirm|validat|attack|scan|prove/.test(x) ? 'test'
    : /report|write.?up|summar/.test(x) ? 'report'
    : null;
  return by(p) ?? by(title.toLowerCase()) ?? 'other';
}

export interface Action {
  id: number;
  name: string;
  label: string;
  target: string;
  category: Category;
  state: 'run' | 'ok' | 'bad';
  detail: Detail | null;
  added: number;
  removed: number;
  elapsedMs?: number;
  tail: string[];
  goal: string;
  /** The stage of the goal it ran under. */
  stage: Stage;
  /** Bumped on every change, so a viewer redraws only when its action moved. */
  rev: number;
}

/** An approval card or a question the run put to a person. */
export interface Ask {
  id: string;
  kind: 'approval' | 'question';
  tool: string;
  summary: string;
  options: string[];
  /** `null` while it waits for an answer. */
  outcome: AskOutcome | null;
  answer?: string;
}

export type LogKind = 'phase' | 'goal' | 'warn' | 'bad' | 'info' | 'agent';
export interface LogLine { id: number; kind: LogKind; text: string; detail?: string }

/** One entry of a run's timeline, in the order it happened. */
export type Item =
  | { kind: 'text'; id: number; text: string }
  | { kind: 'action'; id: number; action: Action }
  | { kind: 'goal'; id: number; index: number; total: number; title: string }
  | { kind: 'note'; id: number; tone: LogKind; text: string; detail?: string }
  | { kind: 'ask'; id: number; ask: Ask }
  /** A note the person sent while the run worked. */
  | { kind: 'you'; id: number; text: string }
  /** A question about the run, answered beside it. */
  | { kind: 'aside'; id: number; question: string; answer: string; noted: boolean };

export interface MissionState {
  /** A name the server gave the session during this run. */
  title: string | null;
  phase: string | null;
  seen: Set<string>;
  goals: Goal[];
  total: number;
  actions: Action[];
  log: LogLine[];
  agent: string;
  iteration: number;
  context: number;
  /** The model's whole context window; 0 when the server didn't say. */
  window: number;
  recoveries: number;
  outcome: Outcome | null;
  stopping: boolean;
  asks: Ask[];
  /** What the agent said and did, interleaved, in order. */
  timeline: Item[];
  /** The engine's latest "still working" line; shown live, never kept. */
  live: string | null;
  /** The run only answered the person: no plan, no report. */
  answered: boolean;
}

const AGENT_MAX = 20_000;
const LOG_MAX = 500;
const TIMELINE_MAX = 5_000;
const TEXT_MAX = 40_000;

/**
 * Notices that only say what is happening right now: the engine's "still
 * working" heartbeat and its step narration ("Fetching example.com…"). They are
 * live status, not history; the step itself is already in the timeline.
 */
const HEARTBEAT = /^(Working\u2026|Working\.\.\.|Working on the next step|Waiting for the model)/;
const progress = (m: string) => HEARTBEAT.test(m) || /(\u2026|\.\.\.)\s*$/.test(m);

function empty(): MissionState {
  return {
    title: null, phase: null, seen: new Set(), goals: [], total: 0, actions: [], log: [], agent: '', iteration: 0,
    context: 0, window: 0, recoveries: 0, outcome: null, stopping: false, asks: [], timeline: [], live: null, answered: false,
  };
}

/** Blocks the agent writes for the engine, not for people. */
const MACHINE_TAGS = ['answer', 'plan', 'review', 'diagnosis', 'tool_use', 'tool_call', 'tool_result'];

/**
 * The agent's text as people should read it: without the `<plan>{…}</plan>`
 * and tool-call blocks it writes for the engine, including one still being
 * streamed (opened but not yet closed).
 */
export function agentProse(text: string): string {
  let out = text;
  for (const tag of MACHINE_TAGS) {
    const close = `</${tag}>`;
    out = out
      .replace(new RegExp(`<${tag}>[\\s\\S]*?${close}`, 'g'), '')
      .replace(new RegExp(`<${tag}>[\\s\\S]*$`), '');
    // A closer left over had its opener cut off (the text is kept from its
    // end): what comes before it is the block's tail.
    const orphan = out.lastIndexOf(close);
    if (orphan >= 0) out = out.slice(orphan + close.length);
  }
  return out.replace(/\n{3,}/g, '\n\n').trim();
}

/** The cards still waiting for a person. */
export function openAsks(s: MissionState | undefined): Ask[] {
  return s && !s.outcome ? s.asks.filter((a) => a.outcome === null) : [];
}

/**
 * One mission's live state. Events mutate it in place (a replay can be
 * thousands of events); subscribers are told at most once per frame.
 */
export class MissionStore {
  state: MissionState = empty();
  version = 0;
  private seq = 0;
  private iterStreamed = false;
  private listeners = new Set<() => void>();
  private pending = 0;

  subscribe = (fn: () => void) => {
    this.listeners.add(fn);
    return () => { this.listeners.delete(fn); };
  };
  getVersion = () => this.version;

  private changed() {
    if (this.pending) return;
    this.pending = window.setTimeout(() => {
      this.pending = 0;
      this.version++;
      for (const fn of this.listeners) fn();
    }, 50);
  }

  private line(kind: LogKind, text: string, detail?: string) {
    const log = this.state.log;
    log.push({ id: ++this.seq, kind, text, detail });
    if (log.length > LOG_MAX) log.splice(0, log.length - LOG_MAX);
    if (kind === 'warn' || kind === 'bad' || kind === 'info' || kind === 'agent') {
      this.item({ kind: 'note', id: this.seq, tone: kind, text, detail });
    }
  }

  private item(it: Item) {
    const t = this.state.timeline;
    t.push(it);
    if (t.length > TIMELINE_MAX) t.splice(0, t.length - TIMELINE_MAX);
  }

  /** The agent's words go into the text entry at the end, or a new one after an action. */
  private say(text: string) {
    const t = this.state.timeline;
    const last = t[t.length - 1];
    if (last?.kind === 'text') last.text = (last.text + text).slice(-TEXT_MAX);
    else this.item({ kind: 'text', id: ++this.seq, text });
  }

  private currentGoal() {
    return this.state.goals.find((g) => g.status === 'run');
  }

  private running(name: string) {
    return this.state.actions.find((a) => a.state === 'run' && a.name === name);
  }

  setStopping(on: boolean) {
    this.state.stopping = on;
    this.changed();
  }

  apply(e: EngineEvent) {
    const s = this.state;
    switch (e.type) {
      case 'title':
        s.title = e.title;
        break;
      case 'phase':
        s.phase = e.name;
        if ((PHASES as readonly string[]).includes(e.name)) s.seen.add(e.name);
        if (e.name !== 'done' && e.name !== 'failed') this.line('phase', pretty(e.name));
        break;
      case 'goal': {
        for (const g of s.goals) if (g.status === 'run') g.status = 'ok';
        while (s.goals.length < e.index) s.goals.push({ id: '', title: 'Earlier goal', status: 'ok', tasks: [], stage: 'other' });
        s.goals[e.index] = { id: e.id, title: e.title, status: 'run', tasks: [], stage: stageOf(e.phase, e.title) };
        s.total = Math.max(e.total, s.goals.length);
        this.line('goal', `Goal ${e.index + 1} of ${s.total}`, e.title);
        this.item({ kind: 'goal', id: ++this.seq, index: e.index, total: s.total, title: e.title });
        break;
      }
      case 'task_started': {
        this.currentGoal()?.tasks.push({ id: e.id, title: e.title, state: 'run' });
        break;
      }
      case 'task_finished':
        for (const g of s.goals) for (const t of g.tasks) if (t.id === e.id) t.state = e.ok ? 'ok' : 'bad';
        break;
      case 'diagnosis':
        s.recoveries++;
        this.line('warn', `Recovering: ${e.cause || 'a step failed'}`, e.action ? `Next: ${e.action}` : undefined);
        break;
      case 'iteration':
        s.iteration = e.n;
        this.iterStreamed = false;
        if (s.agent && !s.agent.endsWith('\n\n')) s.agent += '\n\n';
        {
          const last = s.timeline[s.timeline.length - 1];
          if (last?.kind === 'text' && !last.text.endsWith('\n\n')) last.text += '\n\n';
        }
        break;
      case 'delta':
        this.iterStreamed = true;
        s.agent = (s.agent + e.text).slice(-AGENT_MAX);
        this.say(e.text);
        break;
      case 'reply':
        // A replay has no deltas, only each iteration's reply.
        if (!this.iterStreamed && e.preview) {
          s.agent = (s.agent + e.preview + '\n\n').slice(-AGENT_MAX);
          this.say(e.preview + '\n\n');
        }
        break;
      case 'tool_started': {
        let category = categoryOf(e.name);
        if (category === 'shell' && e.target) category = shellCategory(e.target);
        const action: Action = {
          id: ++this.seq, name: e.name, label: e.label ?? '', target: e.target ?? '', category, state: 'run',
          detail: null, added: 0, removed: 0, tail: [], goal: this.currentGoal()?.title ?? '', stage: this.currentGoal()?.stage ?? 'other', rev: 0,
        };
        s.actions.push(action);
        this.item({ kind: 'action', id: action.id, action });
        break;
      }
      case 'tool_progress': {
        const a = this.running(e.name);
        if (!a) break;
        a.elapsedMs = e.elapsed_ms;
        if (e.output && a.tail[a.tail.length - 1] !== e.output) {
          a.tail.push(e.output);
          if (a.tail.length > 80) a.tail.shift();
        }
        a.rev++;
        break;
      }
      case 'tool_result': {
        let a = this.running(e.name);
        if (!a) {
          a = { id: ++this.seq, name: e.name, label: '', target: '', category: categoryOf(e.name), state: 'run', detail: null,
                added: 0, removed: 0, tail: [], goal: this.currentGoal()?.title ?? '', stage: this.currentGoal()?.stage ?? 'other', rev: 0 };
          s.actions.push(a);
          this.item({ kind: 'action', id: a.id, action: a });
        }
        a.state = e.ok ? 'ok' : 'bad';
        a.detail = e.detail ?? null;
        a.added = e.added;
        a.removed = e.removed;
        if (a.detail?.kind === 'output' && (a.category === 'shell' || a.name === 'ShellExec')) {
          a.category = shellCategory(a.detail.command);
        }
        a.rev++;
        break;
      }
      case 'sub_agent':
        this.line('agent', e.label || `Agent ${e.index + 1}`, [pretty(e.phase), e.note].filter(Boolean).join(' · '));
        break;
      case 'approval': {
        const ask: Ask = { id: e.id, kind: e.kind, tool: e.tool, summary: e.summary, options: e.options ?? [], outcome: null };
        s.asks.push(ask);
        this.item({ kind: 'ask', id: ++this.seq, ask });
        break;
      }
      case 'answered': {
        const a = s.asks.find((x) => x.id === e.id);
        if (a) { a.outcome = e.outcome; a.answer = e.answer; }
        break;
      }
      case 'notice': {
        if (progress(e.message)) { s.live = e.message; break; }
        const paused = /^paused/i.test(e.message);
        this.line(paused ? 'warn' : 'info', e.message);
        break;
      }
      case 'user_note':
        this.item({ kind: 'you', id: ++this.seq, text: e.text });
        break;
      case 'aside':
        this.item({ kind: 'aside', id: ++this.seq, question: e.question, answer: e.answer, noted: !!e.noted });
        break;
      case 'usage':
        s.context = e.context_tokens;
        if (e.window) s.window = e.window;
        break;
      case 'answer':
        s.answered = true;
        // A reply that was streamed as the run's last words isn't shown twice.
        {
          const words = (x: string) => agentProse(x).replace(/\s+/g, ' ').trim();
          const last = s.timeline[s.timeline.length - 1];
          if (!(last?.kind === 'text' && words(last.text).endsWith(words(e.text)))) {
            this.item({ kind: 'text', id: ++this.seq, text: e.text });
          }
        }
        break;
      case 'done':
        this.finish(s.phase === 'paused' ? 'paused' : 'done');
        return;
      case 'error':
        this.line('bad', e.message || 'The mission failed.');
        this.finish('failed');
        return;
    }
    this.changed();
  }

  finish(outcome: Outcome) {
    const s = this.state;
    if (s.outcome) return;
    s.outcome = outcome;
    s.stopping = false;
    s.live = null;
    // A run that ended (or was cut off with the server) answers nothing more.
    for (const a of s.asks) if (a.outcome === null) a.outcome = 'stopped';
    for (const a of s.actions) if (a.state === 'run') { a.state = outcome === 'done' ? 'ok' : 'bad'; a.rev++; }
    for (const g of s.goals) if (g.status === 'run') g.status = outcome === 'done' ? 'ok' : outcome === 'paused' ? 'wait' : 'bad';
    if (outcome === 'done') for (const p of PHASES) s.seen.add(p);
    this.line(outcome === 'done' ? 'phase' : outcome === 'failed' ? 'bad' : 'warn', {
      done: 'Run complete', paused: 'Run paused', failed: 'Run ended without finishing',
      interrupted: 'Run cut off when the server stopped',
    }[outcome]);
    this.changed();
  }

  /** Start over, for a stream that replays the run from its beginning. */
  reset() {
    this.state = empty();
    this.seq = 0;
    this.iterStreamed = false;
    this.changed();
  }

  dispose() {
    window.clearTimeout(this.pending);
    this.pending = 0;
  }
}
