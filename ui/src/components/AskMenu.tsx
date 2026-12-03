import { createContext, useContext, useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { api } from '../api/client';
import { t } from '../lib/i18n';
import { enterKey } from '../lib/keys';
import { Icon } from './Icon';
import { Markdown } from './Markdown';
import { Menu, type MenuItem } from './Menu';

/** What was right-clicked: a name for it and the text a question is answered from. */
export interface AskTarget { label: string; data: string }
export type AskKind = 'explain' | 'cause' | 'fix' | 'custom' | 'agent';
/** A page that answers in its own place (a session's side chat) takes the question. */
export type AskHandler = (target: AskTarget, kind: AskKind, question: string) => void;

const MAX_DATA = 6000;
// Fields, editors and menus keep the browser's own menu.
const NATIVE = 'input, textarea, select, [contenteditable=""], [contenteditable="true"], .cm-editor, .monaco-editor, .ctx-menu, .ask-panel, [data-ask-off]';
const BLOCK = 'li, tr, details, article, pre, .card, .notice, [role="row"], [role="listitem"]';

const oneLine = (s: string) => s.replace(/\s+/g, ' ').trim();
const clip = (s: string, n: number) => (s.length > n ? s.slice(0, n - 1) + '…' : s);

/** The thing under the pointer: selected text, a tagged element, or the nearest block. */
function targetOf(el: Element): AskTarget | null {
  const sel = window.getSelection();
  const picked = sel && !sel.isCollapsed ? sel.toString().trim() : '';
  if (picked && sel!.containsNode(el, true)) return { label: `${t('ask.selection')}: “${clip(oneLine(picked), 40)}”`, data: picked.slice(0, MAX_DATA) };
  const tagged = el.closest('[data-ask]');
  if (tagged) {
    const data = tagged.getAttribute('data-ask-data') || (tagged as HTMLElement).innerText || tagged.textContent || '';
    return { label: clip(oneLine(tagged.getAttribute('data-ask') ?? ''), 80), data: data.trim().slice(0, MAX_DATA) };
  }
  const block = (el.closest(BLOCK) ?? el) as HTMLElement;
  const text = (block.innerText ?? block.textContent ?? '').trim();
  if (text.length < 2) return null;
  const first = text.split('\n').map(oneLine).find(Boolean) ?? '';
  return { label: clip(first, 80), data: text.slice(0, MAX_DATA) };
}

const Slot = createContext<{ current: AskHandler | null }>({ current: null });
const AskFn = createContext<((target: AskTarget, kind: AskKind) => void) | null>(null);

const QUESTION: Record<AskKind, () => string> = {
  explain: () => t('ask.qExplain'), cause: () => t('ask.qCause'), fix: () => t('ask.qFix'), custom: () => '', agent: () => '',
};

/** For a menu of its own (a finding's): ask about something the same way right-click does. */
export function useAsk() {
  return useContext(AskFn);
}

/** While mounted, questions asked by right-click go to `fn` instead of the floating panel. */
export function useAskHandler(fn: AskHandler) {
  const slot = useContext(Slot);
  const latest = useRef(fn);
  latest.current = fn;
  useEffect(() => {
    const call: AskHandler = (...a) => latest.current(...a);
    slot.current = call;
    return () => { if (slot.current === call) slot.current = null; };
  }, [slot]);
}

interface Turn { question: string; answer?: string; error?: string }

/** Right-click anywhere in the main area to ask about what is under the pointer.
 * A page that registered a handler answers in its own place; elsewhere the
 * answer shows in a panel. `project` is whose model and access the question uses. */
export function AskRoot({ project, children }: { project: string | null; children: ReactNode }) {
  const slot = useRef<AskHandler | null>(null);
  const [menu, setMenu] = useState<{ x: number; y: number; target: AskTarget; link: string | null } | null>(null);
  const [panel, setPanel] = useState<{ target: AskTarget; turns: Turn[]; project: string } | null>(null);
  const projectRef = useRef(project);
  projectRef.current = project;

  useEffect(() => {
    const open = (e: MouseEvent) => {
      // A row with its own menu (a session, a finding's title) already handled it.
      if (e.defaultPrevented || e.shiftKey) return;
      const el = e.target instanceof Element ? e.target : null;
      if (!el || !el.closest('main.main') || el.closest(NATIVE)) return;
      if (!slot.current && !projectRef.current) return;
      const target = targetOf(el);
      if (!target) return;
      e.preventDefault();
      const a = el.closest('a[href]') as HTMLAnchorElement | null;
      setMenu({ x: e.clientX, y: e.clientY, target, link: a?.href ?? null });
    };
    document.addEventListener('contextmenu', open);
    return () => document.removeEventListener('contextmenu', open);
  }, []);

  const askHere = (target: AskTarget, question: string, prior: Turn[] = []) => {
    const p = projectRef.current;
    if (!p) return;
    const turns = [...prior, { question }];
    const i = turns.length - 1;
    setPanel({ target, turns, project: p });
    const history = prior.filter((x) => x.answer).map((x) => ({ question: x.question, answer: x.answer as string }));
    api.viewAsk(p, { label: target.label, data: target.data, question, history }).then(
      (r) => setPanel((cur) => (cur && cur.target === target ? { ...cur, turns: cur.turns.map((x, j) => (j === i ? { ...x, answer: r.answer } : x)) } : cur)),
      (err) => setPanel((cur) => (cur && cur.target === target ? { ...cur, turns: cur.turns.map((x, j) => (j === i ? { ...x, error: (err as Error).message } : x)) } : cur)),
    );
  };

  const ask = (target: AskTarget, kind: AskKind, question: string) => {
    if (slot.current) return slot.current(target, kind, question);
    if (kind === 'custom' || kind === 'agent') { setPanel({ target, turns: [], project: projectRef.current ?? '' }); return; }
    askHere(target, question);
  };

  const askRef = useRef(ask);
  askRef.current = ask;
  const [askFn] = useState(() => (target: AskTarget, kind: AskKind) => askRef.current(target, kind, QUESTION[kind]()));

  const items = (m: NonNullable<typeof menu>): MenuItem[] => [
    { label: t('ask.explain'), icon: 'info', onSelect: () => ask(m.target, 'explain', QUESTION.explain()) },
    { label: t('ask.cause'), icon: 'search', onSelect: () => ask(m.target, 'cause', QUESTION.cause()) },
    { label: t('ask.fix'), icon: 'pencil', onSelect: () => ask(m.target, 'fix', QUESTION.fix()) },
    { label: t('ask.custom'), icon: 'chat', onSelect: () => ask(m.target, 'custom', '') },
    ...(slot.current ? [{ label: t('ask.agent'), icon: 'agent' as const, onSelect: () => ask(m.target, 'agent', '') }] : []),
    { label: t('ask.copy'), icon: 'copy', separated: true, onSelect: () => { navigator.clipboard?.writeText(m.target.data).catch(() => {}); } },
    ...(m.link ? [{ label: t('ask.openLink'), icon: 'external' as const, onSelect: () => { window.open(m.link as string, '_blank', 'noopener,noreferrer'); } }] : []),
  ];

  return (
    <Slot.Provider value={slot}>
    <AskFn.Provider value={askFn}>
      {children}
      {menu && <Menu x={menu.x} y={menu.y} label={`${t('ask.menu')}: ${menu.target.label}`} items={items(menu)} onClose={() => setMenu(null)} />}
      {panel && <AskPanel target={panel.target} turns={panel.turns} onAsk={(q) => askHere(panel.target, q, panel.turns)} onClose={() => setPanel(null)} />}
    </AskFn.Provider>
    </Slot.Provider>
  );
}

/** The answers about one right-clicked thing, with room for a follow-up. */
function AskPanel({ target, turns, onAsk, onClose }: { target: AskTarget; turns: Turn[]; onAsk: (q: string) => void; onClose: () => void }) {
  const [draft, setDraft] = useState('');
  const input = useRef<HTMLTextAreaElement>(null);
  const busy = turns.some((x) => x.answer == null && !x.error);
  useEffect(() => { input.current?.focus(); }, [target]);
  useEffect(() => {
    const key = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    document.addEventListener('keydown', key);
    return () => document.removeEventListener('keydown', key);
  }, [onClose]);
  const submit = (e?: FormEvent) => {
    e?.preventDefault();
    const q = draft.trim();
    if (!q || busy) return;
    onAsk(q);
    setDraft('');
  };
  return createPortal(
    <aside className="ask-panel" role="dialog" aria-label={t('ask.about', { label: target.label })}>
      <header>
        <Icon name="chat" size={14} />
        <b title={target.label}>{t('ask.about', { label: target.label })}</b>
        <button type="button" className="icon-btn sm" aria-label={t('ask.close')} title={t('ask.close')} onClick={onClose}><Icon name="close" size={13} /></button>
      </header>
      <div className="ask-turns">
        {turns.map((x, i) => (
          <div key={i} className="ask-turn">
            <p className="ask-q">{x.question}</p>
            {x.error ? <div className="notice" role="alert">{x.error}</div>
              : x.answer != null ? <div className="ask-a"><Markdown source={x.answer} /></div>
              : <p className="hint"><Icon name="wait" size={12} spin /> {t('ask.thinking')}</p>}
          </div>
        ))}
      </div>
      <form onSubmit={submit}>
        <textarea ref={input} rows={2} value={draft} placeholder={turns.length ? t('ask.followUp') : t('ask.custom')} aria-label={t('ask.followUp')}
                  onChange={(e) => setDraft(e.target.value)} onKeyDown={(e) => enterKey(e, () => submit(), setDraft)} />
        <button type="submit" className="send" disabled={busy || !draft.trim()} aria-label={t('session.ask')}><Icon name="send" size={14} /></button>
      </form>
    </aside>,
    document.body,
  );
}
