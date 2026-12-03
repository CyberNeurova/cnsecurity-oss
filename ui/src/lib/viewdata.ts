// What a page shows, written as text for the section helper: a question asked
// about a page is answered from exactly these items.
import type { Action } from '../state/mission';
import type { Finding, TrafficRow } from '../api/types';

/** What the page shows: its name for people, and its items as text. */
export interface ViewData {
  /** "Activity · Failed steps (4)" */
  label: string;
  data: string;
}

/** The most text one page sends with a question. */
export const MAX_VIEW_TEXT = 40_000;

const cut = (s: string | null | undefined, n: number) => {
  const t = (s ?? '').trim();
  return t.length > n ? t.slice(0, n) + '…' : t;
};

/** Items written one after another until the budget runs out. */
export function joinItems(items: string[], total: number): string {
  let out = '';
  let n = 0;
  for (const it of items) {
    if (out.length + it.length > MAX_VIEW_TEXT) break;
    out += it + '\n\n';
    n++;
  }
  if (n < items.length) out += `(${items.length - n} more of ${total} not included: too long)`;
  return out.trim();
}

export function describeAction(a: Action): string {
  const state = a.state === 'bad' ? 'FAILED' : a.state === 'run' ? 'running' : 'ok';
  const lines = [`[${state}] ${a.label || a.name} (tool ${a.name})${a.target ? ` on ${a.target}` : ''}`];
  if (a.goal) lines.push(`goal: ${cut(a.goal, 160)}`);
  const d = a.detail;
  if (d) {
    switch (d.kind) {
      case 'error': lines.push(`error: ${cut(d.message, 1500)}`); break;
      case 'output':
        lines.push(`command: ${cut(d.command, 600)}`, `exit code: ${d.exit_code ?? 'none'}`);
        if (d.stderr.trim()) lines.push(`stderr: ${cut(d.stderr, 1200)}`);
        if (d.stdout.trim()) lines.push(`stdout: ${cut(d.stdout, 1200)}`);
        break;
      case 'site': lines.push(`page: ${d.url} ${d.title}`); break;
      case 'diff': lines.push(`changed file: ${d.path}`); break;
      case 'file': lines.push(`file: ${d.path}\n${cut(d.content, 800)}`); break;
      case 'listing': lines.push(`listing of ${d.target}:\n${cut(d.content, 800)}`); break;
      case 'data': lines.push(`result: ${cut(d.content, 1200)}`); break;
      default: break;
    }
  } else if (a.tail.length) {
    lines.push(`output: ${cut(a.tail.join('\n'), 800)}`);
  }
  return lines.join('\n');
}

export function describeRequest(r: TrafficRow): string {
  const status = r.failed ? `failed: ${r.failed}` : r.status != null ? `${r.status} ${r.statusText}` : 'no response yet';
  return `#${r.n} ${r.method} ${r.url} → ${status}${r.mime ? ` · ${r.mime}` : ''}${r.size != null ? ` · ${r.size} bytes` : ''}${r.ms != null ? ` · ${r.ms} ms` : ''}${r.replayOf != null ? ` · replay of #${r.replayOf}` : ''}`;
}

export function describeFinding(f: Finding): string {
  const lines = [`[${(f.severity ?? 'info').toUpperCase()}] ${f.title ?? 'Untitled'}${f.target ? ` — ${f.target}` : ''}`];
  if (f.status) lines.push(`status: ${f.status}`);
  if (f.description) lines.push(`description: ${cut(f.description, 900)}`);
  if (f.poc) lines.push(`proof of concept: ${cut(f.poc, 600)}`);
  if (f.evidence) lines.push(`evidence: ${cut(f.evidence, 900)}`);
  if (f.proof_quote) lines.push(`quoted proof: ${cut(f.proof_quote, 400)}${f.proof ? ` (${f.proof.state})` : ''}`);
  if (f.business_impact) lines.push(`impact: ${cut(f.business_impact, 400)}`);
  return lines.join('\n');
}
