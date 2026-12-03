import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Icon } from './Icon';

export interface MenuItem {
  label: ReactNode;
  onSelect?: () => void;
  /** Shown as chosen (a radio-like item). */
  checked?: boolean;
  /** A line of text, not something to click. */
  note?: boolean;
}

/** A "…" button with a short menu. Closes on a choice, Escape or a click outside. */
export function MoreMenu({ label, sections }: { label: string; sections: Array<{ title?: string; items: MenuItem[] }> }) {
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const first = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    first.current?.focus();
    const away = (e: MouseEvent) => { if (!root.current?.contains(e.target as Node)) setOpen(false); };
    const esc = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false); };
    document.addEventListener('mousedown', away);
    document.addEventListener('keydown', esc);
    return () => { document.removeEventListener('mousedown', away); document.removeEventListener('keydown', esc); };
  }, [open]);

  const shown = sections.filter((s) => s.items.length > 0);
  const firstItem = shown.flatMap((s) => s.items).find((item) => !item.note);
  return (
    <div className="more" ref={root}>
      <button type="button" className="icon-btn more-btn" aria-label={label} title={label} aria-haspopup="menu" aria-expanded={open}
              onClick={() => setOpen((v) => !v)}>
        <Icon name="menu" size={15} />
      </button>
      {open && (
        <div className="more-menu" role="menu">
          {shown.map((s, i) => (
            <div key={i} className="more-sec" role="group" aria-label={s.title}>
              {s.title && <div className="more-title">{s.title}</div>}
              {s.items.map((item, j) => {
                if (item.note) return <div key={j} className="more-note">{item.label}</div>;
                return (
                  <button key={j} ref={item === firstItem ? first : undefined} type="button" role={item.checked === undefined ? 'menuitem' : 'menuitemradio'}
                          aria-checked={item.checked} className="more-item"
                          onClick={() => { setOpen(false); item.onSelect?.(); }}>
                    <span className="more-check">{item.checked ? <Icon name="ok" size={12} /> : null}</span>
                    {item.label}
                  </button>
                );
              })}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
