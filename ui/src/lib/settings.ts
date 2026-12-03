/** Persistent app settings stored in localStorage, applied to the DOM. */

type TextSize = 'small' | 'medium' | 'large';
type ChatFont = 'sans' | 'mono';
type Motion = 'on' | 'reduced';
type SendWith = 'enter' | 'cmd-enter';

/** Text size multiplies the page's root size, on top of the screen scaling. */
const SIZE_SCALE: Record<TextSize, string> = { small: '0.93', medium: '1', large: '1.07' };

function ls(key: string, fallback: string): string {
  try { return localStorage.getItem(key) ?? fallback; } catch { return fallback; }
}
function lsSet(key: string, val: string) {
  try { localStorage.setItem(key, val); } catch { /* private mode */ }
}

export const settings = {
  get textSize(): TextSize { return ls('cn.textSize', 'medium') as TextSize; },
  get chatFont(): ChatFont { return ls('cn.font', 'sans') as ChatFont; },
  get motion(): Motion { return ls('cn.motion', 'on') as Motion; },
  get sendWith(): SendWith { return ls('cn.sendWith', 'enter') as SendWith; },
  get wrapLines(): boolean { return ls('cn.wrapLines', 'false') === 'true'; },
  get engineUrl(): string { return ls('cn.engineUrl', ''); },
  /** Models a run falls back on, in order; `null`: the server's choice. */
  get fallbacks(): string[] | null {
    const raw = ls('cn.fallbacks', '');
    if (!raw) return null;
    try { const v = JSON.parse(raw); return Array.isArray(v) ? v.filter((x) => typeof x === 'string').slice(0, 3) : null; } catch { return null; }
  },

  setTextSize(v: TextSize) { lsSet('cn.textSize', v); applyTextSize(v); },
  setChatFont(v: ChatFont) { lsSet('cn.font', v); applyChatFont(v); },
  setMotion(v: Motion) { lsSet('cn.motion', v); applyMotion(v); },
  setSendWith(v: SendWith) { lsSet('cn.sendWith', v); },
  setWrapLines(v: boolean) { lsSet('cn.wrapLines', String(v)); applyWrapLines(v); },
  setEngineUrl(v: string) { lsSet('cn.engineUrl', v); },
  setFallbacks(v: string[] | null) {
    if (v === null) { try { localStorage.removeItem('cn.fallbacks'); } catch { /* */ } }
    else lsSet('cn.fallbacks', JSON.stringify(v.slice(0, 3)));
  },

  apply() {
    applyTextSize(this.textSize);
    applyChatFont(this.chatFont);
    applyMotion(this.motion);
    applyWrapLines(this.wrapLines);
  },
};

function applyTextSize(v: TextSize) {
  document.documentElement.style.removeProperty('--font-size-base');
  document.documentElement.style.setProperty('--text-scale', SIZE_SCALE[v]);
}
function applyChatFont(v: ChatFont) {
  document.documentElement.dataset.font = v;
}
function applyMotion(v: Motion) {
  document.documentElement.dataset.motion = v;
}
function applyWrapLines(v: boolean) {
  document.documentElement.dataset.wrapLines = String(v);
}
