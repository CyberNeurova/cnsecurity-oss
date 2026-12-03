import { useRef, useState } from 'react';
import { t } from '../lib/i18n';
import { uiScale } from '../lib/scale';

/** A width remembered per viewer, between `min` and `max`. */
export function useStoredSize(key: string, initial: number, min: number, max: number) {
  const clamp = (v: number) => Math.round(Math.min(max, Math.max(min, v)));
  const [size, setSize] = useState(() => {
    try {
      const v = Number(localStorage.getItem(key));
      return v ? clamp(v) : initial;
    } catch { return initial; }
  });
  const set = (v: number) => {
    const next = clamp(v);
    setSize(next);
    try { localStorage.setItem(key, String(next)); } catch { /* private mode */ }
  };
  return [size, set, clamp] as const;
}

/**
 * A drag handle on one vertical edge of its (relatively positioned) parent.
 * Dragging away from the parent makes it wider; arrows nudge; double-click resets.
 */
export function Grip({ edge, value, onChange, reset, label }: {
  edge: 'left' | 'right';
  value: number;
  onChange: (v: number) => void;
  reset: number;
  label: string;
}) {
  const start = useRef<{ x: number; v: number } | null>(null);
  const grow = (d: number) => (edge === 'right' ? d : -d);
  return (
    <div className={'grip grip-' + edge} role="separator" aria-orientation="vertical" aria-label={label} aria-valuenow={value}
         tabIndex={0} title={t('projects.gripHint')}
         onPointerDown={(e) => { start.current = { x: e.clientX, v: value }; e.currentTarget.setPointerCapture(e.pointerId); }}
         onPointerMove={(e) => { const s = start.current; if (s) onChange(s.v + grow((e.clientX - s.x) / uiScale())); }}
         onPointerUp={() => { start.current = null; }}
         onDoubleClick={() => onChange(reset)}
         onKeyDown={(e) => {
           if (e.key === 'ArrowLeft') onChange(value + grow(-24));
           else if (e.key === 'ArrowRight') onChange(value + grow(24));
         }} />
  );
}
