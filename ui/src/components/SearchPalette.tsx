import { useEffect, useMemo, useRef, useState } from 'react';
import { api } from '../api/client';
import type { Finding, ProjectInfo, ProjectSession } from '../api/types';
import { severityOf, targetLabel } from '../lib/format';
import { t } from '../lib/i18n';
import { MODE_ICON } from '../lib/modes';
import { go, paths } from '../lib/routes';
import { Menu, type MenuItem } from './Menu';
import { Icon, type IconName } from './Icon';

interface Hit { key: string; kind: string; icon: IconName; title: string; sub: string; to: string }

const PER_KIND = 6;

function matches(q: string, ...fields: Array<string | undefined>) {
  const text = fields.filter(Boolean).join(' ').toLowerCase();
  return q.split(/\s+/).every((w) => text.includes(w));
}

/** ⌘K: jump to a session, project or finding. */
export function SearchPalette({ open, onClose, projects, all }: {
  open: boolean;
  onClose: () => void;
  projects: ProjectInfo[];
  all: ProjectSession[];
}) {
  const [q, setQ] = useState('');
  const [active, setActive] = useState(0);
  const [findings, setFindings] = useState<Finding[]>([]);
  const input = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return;
    setQ('');
    setActive(0);
    input.current?.focus();
    api.allFindings().then(setFindings, () => {});
  }, [open]);

  const hits = useMemo<Hit[]>(() => {
    const term = q.trim().toLowerCase();
    const sessions = all.filter((s) => !term || matches(term, s.title, s.project, s.target, s.mode)).slice(0, PER_KIND)
      .map((s) => ({ key: 's' + s.project + s.id, kind: t('projects.sessions'), icon: MODE_ICON[s.mode] ?? 'goal', title: s.title,
                     sub: `${s.project} · ${targetLabel(s.target)}`, to: paths.session(s.project, s.id) }));
    const projs = projects.filter((p) => !term || matches(term, p.name)).slice(0, PER_KIND)
      .map((p) => ({ key: 'p' + p.name, kind: t('projects.projectsKind'), icon: 'folder' as IconName, title: p.name,
                     sub: t(p.sessions === 1 ? 'projects.sessionsOne' : 'projects.sessionsOther', { n: p.sessions }), to: paths.project(p.name) }));
    const finds = term ? findings.filter((f) => matches(term, f.title, f.target, f.category, f.project)).slice(0, PER_KIND)
      .map((f, i) => ({ key: 'f' + (f.id ?? i) + f.project, kind: t('projects.findings'), icon: 'flag' as IconName, title: f.title || t('projects.untitledFinding'),
                        sub: [severityOf(f.severity), f.project, f.target].filter(Boolean).join(' · '),
                        to: f.project ? paths.project(f.project) : paths.findings() })) : [];
    return [...sessions, ...projs, ...finds];
  }, [q, all, projects, findings]);

  // Right-click a result: open it, in a new tab, or copy its link. Hooks stay
  // above the early return, or opening the palette changes their count and React throws.
  const [menu, setMenu] = useState<{ x: number; y: number; hit: Hit } | null>(null);

  if (!open) return null;

  const pick = (h: Hit | undefined) => { if (!h) return; onClose(); go(h.to); };
  const menuItems = (h: Hit): MenuItem[] => [
    { label: t('menu.open'), icon: 'arrow', onSelect: () => pick(h) },
    { label: t('menu.openNewTab'), icon: 'external', onSelect: () => { window.open(location.pathname + h.to, '_blank', 'noopener'); } },
    { label: t('menu.copyLink'), icon: 'copy', onSelect: () => { navigator.clipboard?.writeText(location.origin + location.pathname + h.to).catch(() => {}); } },
  ];

  return (
    <div className="modal-backdrop palette-backdrop" role="dialog" aria-modal="true" aria-label={t('projects.search')}
         onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="palette">
        <div className="palette-input">
          <Icon name="search" size={16} />
          <input ref={input} value={q} placeholder={t('projects.searchPh')} aria-label={t('projects.search')}
                 onChange={(e) => { setQ(e.target.value); setActive(0); }}
                 onKeyDown={(e) => {
                   if (e.key === 'Escape') onClose();
                   else if (e.key === 'ArrowDown') { e.preventDefault(); setActive((a) => Math.min(a + 1, hits.length - 1)); }
                   else if (e.key === 'ArrowUp') { e.preventDefault(); setActive((a) => Math.max(a - 1, 0)); }
                   else if (e.key === 'Enter') pick(hits[active]);
                 }} />
          <kbd className="kbd">Esc</kbd>
        </div>
        <div className="palette-list" role="listbox">
          {menu && <Menu x={menu.x} y={menu.y} label={menu.hit.title} items={menuItems(menu.hit)} onClose={() => setMenu(null)} />}
          {hits.length === 0 && <p className="hint palette-empty">{t('projects.nothingMatches')}</p>}
          {hits.map((h, i) => (
            <div key={h.key}>
              {(i === 0 || hits[i - 1].kind !== h.kind) && <p className="palette-kind">{h.kind}</p>}
              <button type="button" role="option" aria-selected={i === active} className="palette-hit"
                      onMouseEnter={() => setActive(i)} onClick={() => pick(h)}
                      onContextMenu={(e) => { e.preventDefault(); setMenu({ x: e.clientX, y: e.clientY, hit: h }); }}>
                <Icon name={h.icon} size={14} />
                <span className="t">{h.title}</span>
                <span className="s">{h.sub}</span>
              </button>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
