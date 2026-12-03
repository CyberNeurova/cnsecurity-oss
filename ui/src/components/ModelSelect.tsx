import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { api } from '../api/client';
import type { ModelsList } from '../api/types';
import { t } from '../lib/i18n';
import { Icon } from './Icon';

interface Choice {
  /** What the run is started with: a CyberNeurova id, or `provider:model`. */
  value: string | null;
  label: string;
  hint: string;
  group: string;
}

function tokens(n: number): string {
  return n >= 1_000_000 ? `${(n / 1_000_000).toFixed(n % 1_000_000 ? 1 : 0)}M` : `${Math.round(n / 1000)}K`;
}

/** What the default model runs on, for its line in the menu. */
function defaultHint(list: ModelsList): string {
  if (list.default_ready === false) return t('projects.needKey');
  if (list.source === 'plan' && list.default_name) {
    return t('projects.planDefault', { name: list.default_name, size: tokens(list.default_context ?? 0) });
  }
  if (list.source === 'key') return t('projects.keyDefault');
  return t('projects.serverModel');
}

function choicesOf(list: ModelsList): Choice[] {
  const ours: Choice[] = [
    {
      value: null, label: t('projects.default'), group: 'CyberNeurova',
      hint: defaultHint(list),
    },
    ...list.cyberneurova
      .filter((m) => m.id !== list.default)
      .map((m) => ({ value: m.id, label: m.name, hint: t('projects.context', { size: tokens(m.context_tokens) }), group: 'CyberNeurova' })),
  ];
  const theirs = list.providers.flatMap((p) =>
    p.models.map((m) => ({
      value: m.key,
      label: m.name || m.id,
      hint: [m.name ? m.id : '', t('projects.context', { size: tokens(m.context_tokens) }), p.owner === 'company' ? t('projects.companyKey') : ''].filter(Boolean).join(' · '),
      group: p.label && p.label !== p.provider_name ? `${p.provider_name} · ${p.label}` : p.provider_name,
    })),
  );
  // One entry per model: a model reachable through two keys runs on the
  // person's own key first (the server decides), so list it once.
  const seen = new Set<string>();
  return [...ours, ...theirs].filter((c) => {
    const k = String(c.value);
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

/**
 * The model for a run: CyberNeurova's (the default) or one from the person's
 * own provider keys. A menu with a search box, since one key can open hundreds
 * of models (OpenRouter).
 */
export function ModelSelect({ value, onChange, label = t('projects.model'), placeholder, compact = false, title }: {
  value: string | null;
  onChange: (v: string | null, label: string) => void;
  /** The field's name (default "Model"). */
  label?: string;
  /** Shown while nothing listed is chosen. */
  placeholder?: string;
  /** A small button with the name inside (a message box's footer); the menu opens upward. */
  compact?: boolean;
  title?: string;
}) {
  const [list, setList] = useState<ModelsList | null>(null);
  const [failed, setFailed] = useState(false);
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState('');
  const root = useRef<HTMLDivElement>(null);
  const search = useRef<HTMLInputElement>(null);
  const menuId = useId();

  useEffect(() => { api.models().then(setList, () => setFailed(true)); }, []);
  useEffect(() => {
    if (!open) return;
    search.current?.focus();
    const away = (e: MouseEvent) => { if (!root.current?.contains(e.target as Node)) setOpen(false); };
    document.addEventListener('mousedown', away);
    return () => document.removeEventListener('mousedown', away);
  }, [open]);

  const all = useMemo(() => (list ? choicesOf(list) : []), [list]);
  const shown = useMemo(() => {
    const words = q.toLowerCase().split(/\s+/).filter(Boolean);
    const hits = all.filter((c) => words.every((w) => `${c.label} ${c.hint} ${c.group}`.toLowerCase().includes(w)));
    return hits.slice(0, 200);
  }, [all, q]);
  const current = all.find((c) => c.value === value);

  // An older server without /v1/models: type the model id.
  if (failed) {
    return (
      <label className="cf">
        <span>{label}</span>
        <input placeholder={placeholder ?? t('projects.default')} value={value ?? ''} onChange={(e) => onChange(e.target.value.trim() || null, e.target.value.trim())} autoComplete="off" spellCheck={false} />
      </label>
    );
  }

  let group = '';
  return (
    <div className={compact ? 'model-select compact' : 'cf model-select'} ref={root}>
      {!compact && <span>{label}</span>}
      <button type="button" className={compact ? 'picker-btn ms-btn-sm' : 'ms-btn'} aria-haspopup="listbox" aria-expanded={open} aria-controls={open ? menuId : undefined}
              aria-label={compact ? label : undefined} title={title} onClick={() => setOpen((v) => !v)} disabled={!list}>
        {compact && <span className="k">{label}</span>}
        <span className={compact ? 'v' : 'ms-v'}>{current ? current.label : placeholder ?? value ?? t('projects.default')}</span>
        {current && current.group !== 'CyberNeurova' && <span className="ms-g">{current.group}</span>}
        <Icon name="down" size={13} />
      </button>
      {open && (
        <div className="ms-menu" id={menuId} onKeyDown={(e) => { if (e.key === 'Escape') { e.preventDefault(); setOpen(false); } }}>
          <div className="ms-search"><Icon name="search" size={13} />
            <input ref={search} value={q} onChange={(e) => setQ(e.target.value)} placeholder={t('projects.findModel')} aria-label={t('projects.findModel')} spellCheck={false} />
          </div>
          <div className="ms-list" role="listbox" aria-label={t('projects.models')}>
            {shown.map((c) => {
              const head = c.group !== group ? c.group : null;
              group = c.group;
              return (
                <div key={String(c.value)}>
                  {head && <div className="ms-head">{head}</div>}
                  <button type="button" role="option" aria-selected={c.value === value} className="ms-item"
                          onClick={() => { onChange(c.value, c.value === null ? '' : c.label); setOpen(false); setQ(''); }}>
                    <span className="pi-check">{c.value === value ? <Icon name="ok" size={13} /> : null}</span>
                    <span className="pi-text"><span className="pi-label">{c.label}</span><span className="pi-hint">{c.hint}</span></span>
                  </button>
                </div>
              );
            })}
            {shown.length === 0 && <div className="ms-none">{t('projects.noModelMatches')}</div>}
            {list && list.providers.length === 0 && !q && (
              <div className="ms-none">{t('projects.addOwnKey')}</div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
