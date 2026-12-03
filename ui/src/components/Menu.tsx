import { useEffect, useLayoutEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { t } from '../lib/i18n';
import { Icon, type IconName } from './Icon';

export interface MenuItem {
  label: string;
  icon: IconName;
  onSelect: () => void;
  danger?: boolean;
  /** A line above this item. */
  separated?: boolean;
}

/** A menu at a point (a right-click) or under a button (the "…" button): the
 * same items both ways. Arrow keys move, Enter picks, Escape or a click
 * outside closes. */
export function Menu({ x, y, items, label, onClose }: { x: number; y: number; items: MenuItem[]; label: string; onClose: () => void }) {
  const box = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState({ left: x, top: y });

  // Keep it on screen.
  useLayoutEffect(() => {
    const el = box.current;
    if (!el) return;
    const r = el.getBoundingClientRect();
    setPos({ left: Math.max(8, Math.min(x, window.innerWidth - r.width - 8)), top: Math.max(8, Math.min(y, window.innerHeight - r.height - 8)) });
    el.querySelector<HTMLButtonElement>('button')?.focus();
  }, [x, y]);

  useEffect(() => {
    const down = (e: MouseEvent) => { if (!box.current?.contains(e.target as Node)) onClose(); };
    const key = (e: KeyboardEvent) => { if (e.key === 'Escape') { e.preventDefault(); onClose(); } };
    const away = () => onClose();
    document.addEventListener('mousedown', down);
    document.addEventListener('keydown', key);
    window.addEventListener('blur', away);
    window.addEventListener('resize', away);
    return () => {
      document.removeEventListener('mousedown', down);
      document.removeEventListener('keydown', key);
      window.removeEventListener('blur', away);
      window.removeEventListener('resize', away);
    };
  }, [onClose]);

  const move = (e: React.KeyboardEvent) => {
    if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(e.key)) return;
    e.preventDefault();
    const all = [...(box.current?.querySelectorAll<HTMLButtonElement>('button') ?? [])];
    const i = all.indexOf(document.activeElement as HTMLButtonElement);
    const n = e.key === 'Home' ? 0 : e.key === 'End' ? all.length - 1 : (i + (e.key === 'ArrowDown' ? 1 : -1) + all.length) % all.length;
    all[n]?.focus();
  };

  return (
    <div ref={box} className="ctx-menu" role="menu" aria-label={label} style={{ left: pos.left, top: pos.top }} onKeyDown={move}
         onContextMenu={(e) => e.preventDefault()}>
      {items.map((it) => (
        <button key={it.label} type="button" role="menuitem" className={(it.danger ? 'danger' : '') + (it.separated ? ' sep' : '')}
                onClick={() => { onClose(); it.onSelect(); }}>
          <Icon name={it.icon} size={14} />{it.label}
        </button>
      ))}
    </div>
  );
}

/** A yes-or-no question over the page. With `typeToConfirm`, the person types
 * that text first (deleting a whole project). */
export function Confirm({ title, body, confirm, danger, typeToConfirm, canConfirm = true, children, onConfirm, onClose }: {
  title: string; body: string; confirm: string; danger?: boolean; typeToConfirm?: string;
  /** Whatever the dialog asks for has been given (a choice made inside it). */
  canConfirm?: boolean;
  /** A choice to make before confirming (a project to move to). */
  children?: ReactNode;
  onConfirm: () => Promise<void>; onClose: () => void;
}) {
  const [typed, setTyped] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [copied, setCopied] = useState(false);
  const copy = () => {
    if (!typeToConfirm) return;
    navigator.clipboard?.writeText(typeToConfirm).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1200); }, () => {});
  };
  useEffect(() => {
    const key = (e: KeyboardEvent) => { if (e.key === 'Escape' && !busy) onClose(); };
    document.addEventListener('keydown', key);
    return () => document.removeEventListener('keydown', key);
  }, [busy, onClose]);
  const ok = canConfirm && (!typeToConfirm || typed.trim() === typeToConfirm);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!ok) return;
    setBusy(true);
    setError('');
    try { await onConfirm(); onClose(); } catch (err) { setError((err as Error).message); setBusy(false); }
  };
  // Over the whole window, whatever opened it: inside a scrolling or clipped
  // panel (a session's activity, the sidebar) a fixed box is clipped with it.
  return createPortal(
    <div className="modal-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget && !busy) onClose(); }}>
      <form className="modal confirm" role="alertdialog" aria-modal="true" aria-labelledby="confirm-title" onSubmit={submit}>
        <h2 id="confirm-title">{title}</h2>
        <p className="hint">{body}</p>
        {children}
        {typeToConfirm && (
          <div className="field confirm-type">
            <span>{t('menu.typeToConfirm', { name: typeToConfirm })}</span>
            <div className="confirm-name">
              <code>{typeToConfirm}</code>
              <button type="button" className="icon-btn" onClick={copy} aria-label={t('findings.pg.copy')} title={copied ? t('findings.pg.copied') : t('findings.pg.copy')}>
                <Icon name={copied ? 'ok' : 'copy'} size={13} />
              </button>
            </div>
            <input value={typed} onChange={(e) => setTyped(e.target.value)} autoFocus autoComplete="off" spellCheck={false}
                   aria-label={t('menu.typeToConfirm', { name: typeToConfirm })} />
          </div>
        )}
        {error && <div className="notice" role="alert">{error}</div>}
        <div className="np-actions">
          <span className="spacer" />
          <button type="button" className="btn outline small" onClick={onClose} disabled={busy} autoFocus={!typeToConfirm}>{t('findings.cancel')}</button>
          <button type="submit" className={'btn small' + (danger ? ' danger' : '')} disabled={!ok || busy}>{confirm}</button>
        </div>
      </form>
    </div>,
    document.body,
  );
}

/** A name edited in place: Enter or leaving the field saves, Escape cancels. */
export function InlineRename({ value, label, onSave, onDone }: { value: string; label: string; onSave: (v: string) => Promise<void>; onDone: () => void }) {
  const [v, setV] = useState(value);
  const [busy, setBusy] = useState(false);
  const finished = useRef(false);
  const save = async () => {
    if (finished.current) return;
    finished.current = true;
    const next = v.replace(/\s+/g, ' ').trim();
    if (!next || next === value) return onDone();
    setBusy(true);
    try { await onSave(next); } catch { /* the caller shows the error */ } finally { setBusy(false); onDone(); }
  };
  return (
    <input className="inline-rename" value={v} aria-label={label} autoFocus disabled={busy} maxLength={120}
           onFocus={(e) => e.target.select()} onChange={(e) => setV(e.target.value)}
           onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); save(); } if (e.key === 'Escape') { e.preventDefault(); finished.current = true; onDone(); } }}
           onBlur={() => save()} onClick={(e) => e.stopPropagation()} />
  );
}
