import type { KeyboardEvent } from 'react';
import { settings } from './settings';

/** A message box's Enter key. By default Enter sends and Ctrl/⌘/Shift+Enter
 *  starts a new line; with "⌘ Enter" chosen in Settings, the other way round.
 *  Enter that finishes an input-method word (Chinese, Japanese…) does nothing. */
export function enterKey(e: KeyboardEvent<HTMLTextAreaElement>, send: () => void, setValue: (v: string) => void) {
  if (e.key !== 'Enter' || e.nativeEvent.isComposing) return;
  const mod = e.metaKey || e.ctrlKey;
  const enterSends = settings.sendWith === 'enter';
  if (enterSends ? !mod && !e.shiftKey : mod) {
    e.preventDefault();
    send();
    return;
  }
  // Browsers add no line for Ctrl/⌘+Enter, so add it here.
  if (mod) {
    e.preventDefault();
    const el = e.currentTarget;
    const at = el.selectionStart;
    setValue(el.value.slice(0, at) + '\n' + el.value.slice(el.selectionEnd));
    requestAnimationFrame(() => { el.selectionStart = el.selectionEnd = at + 1; });
  }
}
