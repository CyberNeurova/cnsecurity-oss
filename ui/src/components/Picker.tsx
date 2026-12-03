import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { t } from '../lib/i18n';
import { Icon, type IconName } from './Icon';

export interface PickerOption<T> {
  value: T;
  label: string;
  /** One line under the label, saying what the choice does. */
  hint?: string;
  icon?: IconName;
}

/**
 * A compact choice: a button showing the current value, opening a short menu
 * of the options with what each does. Closes on a choice, Escape or a click
 * outside; arrow keys move through the options.
 */
export function Picker<T>({ name, icon, value, options, onChange, align = 'start', field = false, disabled = false, id }: {
  /** What is being chosen ("Mode"), shown small before the value. */
  name: string;
  icon?: IconName;
  value: T;
  options: PickerOption<T>[];
  onChange: (value: T) => void;
  align?: 'start' | 'end';
  /** Look like a form field (full width, bordered), for forms and panels
   * where a label above already names it; the name then isn't repeated. */
  field?: boolean;
  disabled?: boolean;
  id?: string;
}) {
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const items = useRef<Array<HTMLButtonElement | null>>([]);
  const menuId = useId();
  const menu = useRef<HTMLDivElement>(null);
  // Opens upward when there isn't room below (the bottom of a scrolling pane,
  // above the message box), and never runs past what can be seen.
  const [up, setUp] = useState(false);
  const [maxH, setMaxH] = useState<number | undefined>(undefined);
  useLayoutEffect(() => {
    if (!open || !root.current || !menu.current) { setUp(false); setMaxH(undefined); return; }
    let clip = root.current.parentElement;
    while (clip && clip !== document.body && !/(auto|scroll|hidden)/.test(getComputedStyle(clip).overflowY)) clip = clip.parentElement;
    const area = clip && clip !== document.body ? clip.getBoundingClientRect() : { top: 0, bottom: window.innerHeight };
    const at = root.current.getBoundingClientRect();
    const below = Math.min(area.bottom, window.innerHeight) - at.bottom - 12;
    const above = at.top - Math.max(area.top, 0) - 12;
    const need = menu.current.scrollHeight;
    const goUp = need > below && above > below;
    setUp(goUp);
    setMaxH(Math.max(120, Math.min(need, goUp ? above : below)));
  }, [open]);
  const current = options.find((o) => o.value === value) ?? options[0];

  useEffect(() => {
    if (!open) return;
    const at = Math.max(0, options.findIndex((o) => o.value === value));
    items.current[at]?.focus();
    const away = (e: MouseEvent) => { if (!root.current?.contains(e.target as Node)) setOpen(false); };
    document.addEventListener('mousedown', away);
    return () => document.removeEventListener('mousedown', away);
  }, [open, options, value]);

  const close = () => { setOpen(false); button.current?.focus(); };
  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') { e.preventDefault(); close(); return; }
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp' && e.key !== 'Home' && e.key !== 'End') return;
    e.preventDefault();
    const list = items.current.filter(Boolean) as HTMLButtonElement[];
    const at = list.indexOf(document.activeElement as HTMLButtonElement);
    const next = e.key === 'Home' ? 0 : e.key === 'End' ? list.length - 1
      : (at + (e.key === 'ArrowDown' ? 1 : -1) + list.length) % list.length;
    list[next]?.focus();
  };

  return (
    <div className={'picker' + (field ? ' field' : '')} ref={root} onKeyDown={open ? onKey : undefined}>
      <button ref={button} id={id} type="button" className="picker-btn" disabled={disabled} aria-haspopup="menu" aria-expanded={open} aria-controls={open ? menuId : undefined}
              aria-label={t('projects.pickerAria', { name, label: current?.label ?? '' })}
              title={current?.hint} onClick={() => setOpen((v) => !v)}
              onKeyDown={(e) => { if (!open && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) { e.preventDefault(); setOpen(true); } }}>
        {(current?.icon ?? icon) && <Icon name={current?.icon ?? icon!} size={14} />}
        {!field && <span className="k">{name}</span>}
        <span className="v">{current?.label}</span>
        <Icon name="down" size={13} />
      </button>
      {open && (
        <div id={menuId} ref={menu} className={'picker-menu' + (align === 'end' ? ' end' : '') + (up ? ' up' : '')} role="menu" aria-label={name}
             style={maxH ? { maxHeight: maxH } : undefined}>
          {options.map((o, i) => (
            <button key={String(o.value ?? 'auto')} ref={(el) => { items.current[i] = el; }} type="button"
                    role="menuitemradio" aria-checked={o.value === value} className="picker-item"
                    onClick={() => { onChange(o.value); close(); }}>
              <span className="pi-check">{o.value === value ? <Icon name="ok" size={13} /> : null}</span>
              <span className="pi-text">
                <span className="pi-label">{o.icon && <Icon name={o.icon} size={13} />}{o.label}</span>
                {o.hint && <span className="pi-hint">{o.hint}</span>}
              </span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
