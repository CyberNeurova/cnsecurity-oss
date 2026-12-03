import { createContext, useContext } from 'react';
import type { ViewRef } from '../../api/types';
import { t } from '../../lib/i18n';

/** What a session lets a view do: open what an item stands for, or open a saved view. */
export interface ViewActions {
  openRef: (ref: ViewRef) => void;
  openView: (id: string) => void;
}
export const ViewActionsContext = createContext<ViewActions | null>(null);
export const useOpenRef = () => useContext(ViewActionsContext)?.openRef ?? null;
export const useOpenView = () => useContext(ViewActionsContext)?.openView ?? null;

export function refLabel(ref: ViewRef): string {
  if (ref.file) return ref.file + (ref.line ? `:${ref.line}` : '');
  if (ref.url) return ref.url;
  if (ref.finding) return t('session2.findingRef', { id: ref.finding });
  if (ref.exchange) return t('session2.requestRef', { id: ref.exchange });
  return '';
}

/** Whether a session can open the ref: a file, a page, a finding, or a
 * recorded request of the run shown (in the Traffic tab). */
export const canOpen = (ref: ViewRef | undefined) => Boolean(ref && (ref.file || ref.url || ref.finding || ref.exchange));

const BAD = /\b(critical|high|bad|fail(ed|ing)?|error|open|vulnerable|exposed|down|regressed)\b/i;
const WARN = /\b(medium|warn(ing)?|pending|unknown|partial|stale|new)\b/i;
const OK = /\b(ok|pass(ed)?|done|fixed|verified|up|healthy|closed|safe|low)\b/i;

/** A colour for a free-text status word. */
export function statusTone(s: string | undefined): 'bad' | 'warn' | 'ok' | '' {
  if (!s) return '';
  if (BAD.test(s)) return 'bad';
  if (WARN.test(s)) return 'warn';
  if (OK.test(s)) return 'ok';
  return '';
}

const HUES = [172, 24, 252, 330, 200, 88, 44, 286, 0, 140];
/** A stable hue per group id. */
export function hueOf(group: string): number {
  let h = 0;
  for (const c of group) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return HUES[h % HUES.length];
}
