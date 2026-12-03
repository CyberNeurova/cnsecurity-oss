import { useState, type MouseEvent } from 'react';
import { api } from '../api/client';
import type { ProjectInfo } from '../api/types';
import { t } from '../lib/i18n';
import { go, paths } from '../lib/routes';
import { Icon } from './Icon';
import { Confirm, Menu, type MenuItem } from './Menu';

/** What a row needs to offer the session menu. */
export interface MenuSession { id: string; title: string; pinned?: boolean; archived?: boolean }

/**
 * The session menu for rows outside the sidebar (the project page, the
 * Security testing and Research lists): the same items as the sidebar's, by
 * right-click or "…". Returns `open` for a row's handlers and the menu and
 * dialogs to render once.
 */
export function useSessionMenu(onChanged: () => void) {
  const [menu, setMenu] = useState<{ x: number; y: number; project: string; s: MenuSession } | null>(null);
  const [confirm, setConfirm] = useState<{ project: string; s: MenuSession } | null>(null);
  const [moving, setMoving] = useState<{ project: string; s: MenuSession } | null>(null);
  const [projects, setProjects] = useState<ProjectInfo[]>([]);
  const [moveTo, setMoveTo] = useState('');
  const act = (f: () => Promise<unknown>) => f().then(onChanged, () => {});

  const open = (e: MouseEvent, project: string, s: MenuSession) => {
    e.preventDefault();
    e.stopPropagation();
    const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
    setMenu(e.type === 'contextmenu' ? { x: e.clientX, y: e.clientY, project, s } : { x: r.right - 4, y: r.bottom + 4, project, s });
  };

  const items = (project: string, s: MenuSession): MenuItem[] => [
    { label: t('menu.openNewTab'), icon: 'external', onSelect: () => { window.open(location.pathname + paths.session(project, s.id), '_blank', 'noopener'); } },
    { label: s.pinned ? t('menu.unpin') : t('menu.pin'), icon: 'pin', onSelect: () => act(() => api.updateSession(project, s.id, { pinned: !s.pinned })) },
    { label: t('menu.moveTo'), icon: 'move', onSelect: () => { setMoving({ project, s }); api.projects().then(setProjects, () => setProjects([])); } },
    { label: s.archived ? t('menu.unarchive') : t('menu.archive'), icon: 'archive', onSelect: () => act(() => api.updateSession(project, s.id, { archived: !s.archived })) },
    { label: t('menu.copyLink'), icon: 'copy', onSelect: () => { navigator.clipboard?.writeText(location.origin + location.pathname + paths.session(project, s.id)).catch(() => {}); } },
    { label: t('menu.delete'), icon: 'trash', danger: true, separated: true, onSelect: () => setConfirm({ project, s }) },
  ];

  const node = (
    <>
      {menu && <Menu x={menu.x} y={menu.y} label={menu.s.title} items={items(menu.project, menu.s)} onClose={() => setMenu(null)} />}
      {confirm && (
        <Confirm title={t('menu.deleteSessionTitle')} body={t('menu.deleteSessionBody', { name: confirm.s.title })} confirm={t('menu.delete')} danger
                 onClose={() => setConfirm(null)}
                 onConfirm={async () => { await api.deleteSession(confirm.project, confirm.s.id); onChanged(); }} />
      )}
      {moving && (
        <Confirm title={t('menu.moveTitle')} body={t('menu.moveBody', { name: moving.s.title })} confirm={t('menu.move')}
                 canConfirm={Boolean(moveTo)} onClose={() => { setMoving(null); setMoveTo(''); }}
                 onConfirm={async () => {
                   await api.moveSession(moving.project, moving.s.id, moveTo);
                   setMoveTo('');
                   onChanged();
                   go(paths.session(moveTo, moving.s.id));
                 }}>
          <div className="move-list" role="radiogroup" aria-label={t('menu.moveTitle')}>
            {projects.filter((x) => x.name !== moving.project).map((x) => (
              <button key={x.name} type="button" role="radio" aria-checked={moveTo === x.name} className={'move-opt' + (moveTo === x.name ? ' on' : '')}
                      onClick={() => setMoveTo(x.name)}>
                <Icon name={x.program ? 'flag' : 'folder'} size={14} /><span className="nm">{x.name}</span>
                {moveTo === x.name && <Icon name="ok" size={13} />}
              </button>
            ))}
          </div>
        </Confirm>
      )}
    </>
  );
  return { open, node };
}
