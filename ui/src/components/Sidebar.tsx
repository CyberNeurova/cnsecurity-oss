import { useEffect, useRef, useState } from 'react';
import { api, token } from '../api/client';
import type { ModeId, ProjectInfo, ProjectSession, SessionSummary } from '../api/types';
import { MODE_ICON, STATUS, asShownMode } from '../lib/modes';
import { ago, targetLabel } from '../lib/format';
import { go, lastProject, paths, type Route, goNewSession } from '../lib/routes';
import { Icon, type IconName } from './Icon';
import { ProfileMenu } from './ProfileMenu';
import { initials } from './Account';
import type { SettingsTab } from './Settings';
import { usePlan } from '../lib/plan';
import { t } from '../lib/i18n';
import { Logo } from './Logo';
import { SkeletonList } from './Skeleton';
import { Confirm, InlineRename, Menu, type MenuItem } from './Menu';

const MODES = ['security', 'research'] as const;
const MODE_LABEL = { security: 'nav.security', research: 'nav.research' } as const;

type Busy = NonNullable<SessionSummary['busy']>;

/** At most this many sessions under the open project in the sidebar. */
const SIDE_MAX = 8;

/** The Platform group: settings tabs that are pages of their own. */
export const PLATFORM: ReadonlyArray<readonly [SettingsTab, IconName, 'set.models' | 'set.usage' | 'set.notifications' | 'set.billing']> = [
  ['models', 'chip', 'set.models'],
  ['usage', 'activity', 'set.usage'],
  ['notifications', 'send', 'set.notifications'],
  ['billing', 'doc', 'set.billing'],
];

/** Which sidebar groups are folded, remembered on this device. */
function useFolds() {
  const read = (): Set<string> => {
    try { return new Set(JSON.parse(localStorage.getItem('cn.side.folded') ?? '[]') as string[]); } catch { return new Set(); }
  };
  const [folded, setFolded] = useState<Set<string>>(read);
  const toggle = (id: string) => setFolded((f) => {
    const n = new Set(f);
    if (n.has(id)) n.delete(id); else n.add(id);
    try { localStorage.setItem('cn.side.folded', JSON.stringify([...n])); } catch { /* private mode */ }
    return n;
  });
  return { open: (id: string) => !folded.has(id), toggle };
}

/** A group's heading: its name and a fold arrow; extra controls on the right. */
function GroupHead({ id, label, open, onToggle, children }: { id: string; label: string; open: boolean; onToggle: () => void; children?: React.ReactNode }) {
  return (
    <div className="side-group">
      <button type="button" className="side-group-btn" aria-expanded={open} aria-controls={'side-' + id} onClick={onToggle}>
        {label}<Icon name={open ? 'down' : 'arrow'} size={11} />
      </button>
      {children}
    </div>
  );
}

/** How hard a running session is working: steps in the last minute. */
function pace(b: Busy | undefined): string {
  if (!b) return 'warm';
  if (b.last && Date.now() / 1000 - b.last > 120) return 'quiet';
  return b.per_minute >= 6 ? 'hot' : b.per_minute >= 2 ? 'warm' : 'calm';
}

type Group = 'pinned' | 'today' | 'yesterday' | 'week' | 'month' | 'older';
const GROUPS: Group[] = ['pinned', 'today', 'yesterday', 'week', 'month', 'older'];

/** Where a session sits in the list: pinned, or by its last activity. */
function groupOf(s: SessionSummary): Group {
  if (s.pinned) return 'pinned';
  const day = new Date(); day.setHours(0, 0, 0, 0);
  const start = day.getTime() / 1000;
  const u = s.updated;
  if (u >= start) return 'today';
  if (u >= start - 86400) return 'yesterday';
  if (u >= start - 7 * 86400) return 'week';
  if (u >= start - 30 * 86400) return 'month';
  return 'older';
}

/** A target as a short place name: the host, or the path's last part. */
function placeOf(target: string): string {
  const l = targetLabel(target);
  // A folder or a description ("Project files"), not an address: as it is.
  if (/\s/.test(l) || !l.includes('.') || l.startsWith('/') || l.startsWith('.')) return l;
  try { return new URL(l.includes('://') ? l : 'https://' + l).host || l; } catch { return l; }
}

/** "Scanning ports · 14 steps", or how long it has been quiet. */
function busyLine(b: Busy): string {
  const quiet = b.last ? Math.floor(Date.now() / 1000 - b.last) : 0;
  const what = quiet > 120 ? t('settings.sideThinking', { n: Math.round(quiet / 60) }) : b.doing || t('settings.sideWorking');
  return t(b.steps === 1 ? 'settings.sideStepsOne' : 'settings.sideStepsOther', { what, n: b.steps });
}

export function Sidebar({ route, projects, project, sessions, sessionsLoading = false, session, all, openFindings, toTriage = 0, engine, needsToken, onToken, onChanged, onOpenSettings, onSearch, onClose }: {
  route: Route;
  projects: ProjectInfo[];
  project: string | null;
  /** The open project's sessions. */
  sessions: SessionSummary[];
  /** Still loading them: rows of placeholder instead of "no sessions". */
  sessionsLoading?: boolean;
  session: string | null;
  /** Sessions across every project, newest first. */
  all: ProjectSession[];
  openFindings: number;
  /** Findings waiting for a person's call. */
  toTriage?: number;
  engine: 'ok' | 'bad' | 'wait';
  needsToken: boolean;
  onToken: () => void;
  /** Sessions or projects were renamed, pinned, archived or deleted. */
  onChanged: () => void;
  onOpenSettings: (tab?: SettingsTab) => void;
  onSearch: () => void;
  /** Closes the drawer on small screens. */
  onClose: () => void;
}) {
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set(project ? [project] : []));
  const [tokenOpen, setTokenOpen] = useState(needsToken);
  const [tokenVal, setTokenVal] = useState(token.get());
  const [profileOpen, setProfileOpen] = useState(false);
  const tokenRef = useRef<HTMLInputElement>(null);
  const [menu, setMenu] = useState<{ x: number; y: number; project: string; session?: SessionSummary } | null>(null);
  const [renaming, setRenaming] = useState<{ project: string; session?: string } | null>(null);
  const [confirm, setConfirm] = useState<{ project: string; session?: SessionSummary } | null>(null);
  // Select mode: tick sessions of one project, then delete them together.
  const [selecting, setSelecting] = useState<string | null>(null);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [bulk, setBulk] = useState(false);
  // A session being moved to another project (picked in a small dialog).
  const [moving, setMoving] = useState<{ project: string; session: SessionSummary } | null>(null);
  const [moveTo, setMoveTo] = useState('');
  const [showArchived, setShowArchived] = useState(false);
  const [failed, setFailed] = useState('');
  const act = async (f: () => Promise<unknown>) => {
    setFailed('');
    try { await f(); onChanged(); } catch (e) { setFailed((e as Error).message); throw e; }
  };
  const openMenu = (e: React.MouseEvent, project: string, s?: SessionSummary) => {
    e.preventDefault();
    e.stopPropagation();
    const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
    // A right-click opens at the pointer; the "…" button under itself.
    setMenu(e.type === 'contextmenu' ? { x: e.clientX, y: e.clientY, project, session: s } : { x: r.right - 4, y: r.bottom + 4, project, session: s });
  };
  // The chat app's order: pin, rename, move, archive, copy link; delete apart.
  const sessionItems = (p: string, s: SessionSummary): MenuItem[] => [
    { label: s.pinned ? t('menu.unpin') : t('menu.pin'), icon: 'pin', onSelect: () => { act(() => api.updateSession(p, s.id, { pinned: !s.pinned })).catch(() => {}); } },
    { label: t('menu.rename'), icon: 'pencil', onSelect: () => setRenaming({ project: p, session: s.id }) },
    ...(projects.length > 1 ? [{ label: t('menu.moveTo'), icon: 'move' as const, onSelect: () => setMoving({ project: p, session: s }) }] : []),
    { label: s.archived ? t('menu.unarchive') : t('menu.archive'), icon: 'archive', onSelect: () => { act(() => api.updateSession(p, s.id, { archived: !s.archived })).catch(() => {}); } },
    { label: t('menu.copyLink'), icon: 'copy', onSelect: () => { navigator.clipboard?.writeText(location.origin + location.pathname + paths.session(p, s.id)).catch(() => {}); } },
    { label: t('menu.delete'), icon: 'trash', danger: true, separated: true, onSelect: () => setConfirm({ project: p, session: s }) },
  ];
  const projectItems = (p: string): MenuItem[] => [
    { label: t('menu.newSession'), icon: 'plus', onSelect: () => goNewSession(p) },
    { label: t('menu.rename'), icon: 'pencil', onSelect: () => setRenaming({ project: p }) },
    { label: t('menu.selectSessions'), icon: 'listcheck', onSelect: () => { if (p !== project) go(paths.project(p)); setSelecting(p); setPicked(new Set()); } },
    { label: t('menu.delete'), icon: 'trash', danger: true, separated: true, onSelect: () => setConfirm({ project: p }) },
  ];
  const { me, locked, label, account: acct } = usePlan();
  const company = acct?.company?.kind === 'company' ? acct.company.name : null;
  const role = acct?.company?.kind === 'company' ? acct.company.role : undefined;
  const folds = useFolds();
  const settingsAt = (tab: SettingsTab) => { onClose(); onOpenSettings(tab); };
  const account = me?.account ?? null;

  useEffect(() => {
    if (project) setExpanded((e) => new Set(e).add(project));
  }, [project]);

  useEffect(() => { if (needsToken) { setTokenOpen(true); tokenRef.current?.focus(); } }, [needsToken]);

  const currentMode = asShownMode(session ? sessions.find((s) => s.id === session)?.mode : undefined);
  const count = (m: ModeId) => all.filter((s) => asShownMode(s.mode) === m).length;

  const newSession = () => {
    const saved = lastProject.get();
    const target = project ?? (saved && projects.some((p) => p.name === saved) ? saved : projects[0]?.name);
    if (target) goNewSession(target); else go(paths.newProject());
  };

  const toggle = (name: string, active: boolean) => {
    if (!active) { go(paths.project(name)); return; }
    setExpanded((e) => {
      const n = new Set(e);
      if (n.has(name)) n.delete(name); else n.add(name);
      return n;
    });
  };

  return (
    <aside className="side" aria-label={t('settings.sideNav')}>
      <div className="side-brand">
        <div className="brand"><Logo size={22} /><span className="brand-name">CN Security</span></div>
        <button type="button" className="icon-btn side-close" aria-label={t('settings.sideCloseMenu')} onClick={onClose}><Icon name="bad" size={16} /></button>
      </div>

      <button type="button" className="btn side-new" onClick={newSession}><Icon name="plus" size={14} />{t('nav.newSession')}</button>

      <button type="button" className="side-search" onClick={onSearch}>
        <Icon name="search" size={14} /><span>{t('nav.search')}</span><kbd className="kbd">⌘K</kbd>
      </button>

      <div className="side-scroll">
        <GroupHead id="overview" label={t('shell.overview')} open={folds.open('overview')} onToggle={() => folds.toggle('overview')} />
        {folds.open('overview') && (
          <nav id="side-overview" className="side-nav" aria-label={t('shell.overview')}>
            <button type="button" className="nav-btn" aria-current={route.name === 'dashboard' ? 'page' : undefined}
                    onClick={() => go(paths.dashboard())}>
              <Icon name="grid" size={15} />{t('dash.title')}
            </button>
            <button type="button" className="nav-btn" aria-current={route.name === 'triage' ? 'page' : undefined}
                    onClick={() => go(paths.triage())}>
              <Icon name="listcheck" size={15} />{t('triage.title')}
              {toTriage > 0 && <span className="nav-n">{toTriage}</span>}
            </button>
            {MODES.map((m) => (
              <button key={m} type="button"
                      className={`nav-btn mode-${m}${currentMode === m ? ' cur' : ''}`}
                      aria-current={route.name === 'mode' && asShownMode(route.mode) === m ? 'page' : undefined}
                      onClick={() => go(paths.mode(m))}>
                <Icon name={MODE_ICON[m]} size={15} />{t(MODE_LABEL[m])}
                {count(m) > 0 && <span className="nav-n">{count(m)}</span>}
              </button>
            ))}
            <button type="button" className="nav-btn" aria-current={route.name === 'findings' ? 'page' : undefined}
                    onClick={() => go(paths.findings())}>
              <Icon name="flag" size={15} />{t('nav.findings')}
              {openFindings > 0 && <span className="nav-n">{openFindings}</span>}
            </button>
          </nav>
        )}

        <GroupHead id="projects" label={t('nav.projects')} open={folds.open('projects')} onToggle={() => folds.toggle('projects')}>
          <button type="button" className="icon-btn xs" aria-label={t('projects.np.title')} title={t('projects.np.title')}
                  onClick={() => go(paths.newProject())}><Icon name="plus" size={13} /></button>
        </GroupHead>
        {folds.open('projects') && <div id="side-projects">
        {projects.length === 0 && <p className="hint side-empty">{t('nav.noProjects')}</p>}
        {projects.map((p) => {
          const isActive = p.name === project;
          const isOpen = isActive && expanded.has(p.name);
          return (
            <div key={p.name} className="proj-group">
              <div className="row-wrap" onContextMenu={(e) => openMenu(e, p.name)}>
                {renaming && renaming.project === p.name && !renaming.session ? (
                  <div className="proj-row on"><Icon name="folder" size={14} />
                    <InlineRename value={p.name} label={t('menu.rename')} onDone={() => setRenaming(null)}
                                  onSave={(v) => act(async () => { const r = await api.renameProject(p.name, v); if (isActive) go(paths.project(r.name)); })} /></div>
                ) : (
                  <button type="button" className={`proj-row${isActive ? ' on' : ''}`} aria-expanded={isActive ? isOpen : undefined}
                          onClick={() => toggle(p.name, isActive)}>
                    <Icon name={p.program ? 'flag' : 'folder'} size={14} />
                    <span className="nm">{p.name}</span>
                    {isActive && <Icon name={isOpen ? 'up' : 'down'} size={12} />}
                  </button>
                )}
                <button type="button" className="row-more" aria-label={t('menu.more', { name: p.name })} aria-haspopup="menu"
                        onClick={(e) => openMenu(e, p.name)}><Icon name="menu" size={13} /></button>
              </div>
              {isOpen && (
                <div className="sess-list">
                  {selecting === p.name && (() => {
                    const visibleIds = sessions.filter((s) => showArchived || !s.archived).map((s) => s.id);
                    const all = visibleIds.length > 0 && visibleIds.every((id) => picked.has(id));
                    return (
                      <div className="select-bar" role="toolbar" aria-label={t('menu.selectSessions')}>
                        <button type="button" className="sb-all" aria-pressed={all} title={all ? t('menu.deselectAll') : t('menu.selectAll')}
                                aria-label={all ? t('menu.deselectAll') : t('menu.selectAll')} onClick={() => setPicked(all ? new Set() : new Set(visibleIds))}>
                          <Icon name={all ? 'checkbox' : 'square'} size={14} />
                        </button>
                        <span className="sb-n">{t('menu.nSelected', { n: picked.size })}</span>
                        <button type="button" className="icon-btn sm danger" disabled={picked.size === 0} aria-label={t('menu.deleteSelected')} title={t('menu.deleteSelected')}
                                onClick={() => setBulk(true)}><Icon name="trash" size={13} /></button>
                        <button type="button" className="link-btn" onClick={() => { setSelecting(null); setPicked(new Set()); }}>{t('menu.cancel')}</button>
                      </div>
                    );
                  })()}
                  {(() => {
                    const every = sessions.filter((s) => showArchived || !s.archived || s.id === session);
                    // A busy project mustn't push the rest of the sidebar away: the
                    // ones that matter now, then the most recent, up to SIDE_MAX.
                    const keep = (s: SessionSummary) => s.pinned || s.status === 'running' || (s.waiting ?? 0) > 0 || s.id === session;
                    const room = Math.max(0, SIDE_MAX - every.filter(keep).length);
                    const recent = new Set(every.filter((s) => !keep(s)).sort((a, b) => b.updated - a.updated).slice(0, room).map((s) => s.id));
                    const list = selecting === p.name ? every : every.filter((s) => keep(s) || recent.has(s.id));
                    const used = GROUPS.filter((g) => list.some((s) => groupOf(s) === g));
                    return used.flatMap((g) => [
                      ...(used.length > 1 || g === 'pinned' ? [<p key={'g-' + g} className="sess-group">{t(`nav.group.${g}` as Parameters<typeof t>[0])}</p>] : []),
                      ...list.filter((s) => groupOf(s) === g).map((s) => (
                    <div key={s.id} className="row-wrap" onContextMenu={(e) => openMenu(e, p.name, s)}>
                      {renaming && renaming.session === s.id ? (
                        <div className={`sess-item on mode-${s.mode || 'none'}`}><i />
                          <InlineRename value={s.title} label={t('menu.rename')} onDone={() => setRenaming(null)}
                                        onSave={(v) => act(() => api.updateSession(p.name, s.id, { title: v }))} /></div>
                      ) : (
                        selecting === p.name ? (
                          <button type="button" className={`sess-item select mode-${s.mode || 'none'}${picked.has(s.id) ? ' picked' : ''}`} aria-pressed={picked.has(s.id)}
                                  onClick={() => setPicked((x) => { const n = new Set(x); if (n.has(s.id)) n.delete(s.id); else n.add(s.id); return n; })}>
                            <Icon name={picked.has(s.id) ? 'checkbox' : 'square'} size={14} />
                            <span className="sess-text"><span className="nm">{s.title}</span><small className="sess-meta">{placeOf(s.target)} · {ago(s.updated)}</small></span>
                          </button>
                        ) :
                        <button type="button"
                                className={`sess-item mode-${s.mode || 'none'}${s.status === 'running' ? ' running ' + pace(s.busy) : ''}${session === s.id ? ' on' : ''}${s.archived ? ' archived' : ''}`}
                                title={`${s.title} · ${s.waiting ? t('settings.sideNeedsInput') : STATUS[s.status].label}${s.busy ? ` · ${busyLine(s.busy)}` : ''}`}
                                onClick={() => go(paths.session(p.name, s.id))}>
                          <i />
                          <span className="sess-text">
                            <span className="nm">{s.title}</span>
                            {s.status === 'running' && s.busy && !s.waiting
                              ? <small className="sess-doing">{busyLine(s.busy)}</small>
                              : <small className="sess-meta">{placeOf(s.target)} · {ago(s.updated)}</small>}
                          </span>
                          {s.waiting ? <span className="needs-you">{t('settings.sideNeedsYou')}</span> : null}
                        </button>
                      )}
                      {selecting !== p.name && (
                        <button type="button" className="row-more" aria-label={t('menu.more', { name: s.title })} aria-haspopup="menu"
                                onClick={(e) => openMenu(e, p.name, s)}><Icon name="menu" size={13} /></button>
                      )}
                    </div>
                      )),
                    ]);
                  })()}
                  {!sessionsLoading && selecting !== p.name && sessions.filter((s) => showArchived || !s.archived).length > SIDE_MAX && (
                    <a className="link-btn sess-all" href={paths.projectTab(p.name, 'sessions')}>
                      {t('proj.allSessionsSide', { n: sessions.filter((s) => showArchived || !s.archived).length })}
                    </a>
                  )}
                  {sessionsLoading ? <SkeletonList rows={3} label={t('projects.loading')} />
                    : sessions.length === 0 && <p className="hint sm">{t('settings.sideNoSessions')}</p>}
                  {sessions.some((s) => s.archived) && (
                    <button type="button" className="link-btn sess-archived" onClick={() => setShowArchived((v) => !v)}>
                      {showArchived ? t('menu.hideArchived') : t('menu.showArchived', { n: sessions.filter((s) => s.archived).length })}
                    </button>
                  )}
                </div>
              )}
            </div>
          );
        })}
        </div>}

        {/* On a wide screen these two are menus in the top bar. */}
        <div className="side-moved">
        <GroupHead id="intel" label={t('shell.intelligence')} open={folds.open('intel')} onToggle={() => folds.toggle('intel')} />
        {folds.open('intel') && (
          <nav id="side-intel" className="side-nav" aria-label={t('shell.intelligence')}>
            <button type="button" className="nav-btn" aria-current={route.name === 'programs' ? 'page' : undefined}
                    onClick={() => go(paths.programs())}>
              <Icon name="globe" size={15} />{t('nav.programs')}
            </button>
            <button type="button" className="nav-btn" aria-current={route.name === 'targets' || route.name === 'target' ? 'page' : undefined}
                    onClick={() => go(paths.targets())}>
              <Icon name="target" size={15} />{t('nav.targets')}
            </button>
            <button type="button" className="nav-btn" aria-current={route.name === 'methods' ? 'page' : undefined}
                    onClick={() => go(paths.methods())}>
              <Icon name="book" size={15} />{t('methods.nav')}
            </button>
          </nav>
        )}

        <GroupHead id="platform" label={t('shell.platform')} open={folds.open('platform')} onToggle={() => folds.toggle('platform')} />
        {folds.open('platform') && (
          <nav id="side-platform" className="side-nav" aria-label={t('shell.platform')}>
            {PLATFORM.filter(([tab]) => (tab !== 'billing' || (me && !me.local)) && (tab !== 'models' || me?.own_keys !== false)).map(([tab, icon, label]) => (
              <button key={tab} type="button" className="nav-btn" aria-current={route.name === 'settings' && route.tab === tab ? 'page' : undefined}
                      onClick={() => { onClose(); go(paths.settings(tab)); }}>
                <Icon name={icon} size={15} />{t(label)}
              </button>
            ))}
          </nav>
        )}
        </div>
      </div>

      {failed && <div className="notice side-error" role="alert" onClick={() => setFailed('')}>{failed}</div>}
      {menu && (
        <Menu x={menu.x} y={menu.y} label={menu.session ? menu.session.title : menu.project} onClose={() => setMenu(null)}
              items={menu.session ? sessionItems(menu.project, menu.session) : projectItems(menu.project)} />
      )}
      {moving && (
        <Confirm title={t('menu.moveTitle')} body={t('menu.moveBody', { name: moving.session.title })} confirm={t('menu.move')}
                 canConfirm={Boolean(moveTo)} onClose={() => { setMoving(null); setMoveTo(''); }}
                 onConfirm={() => act(async () => {
                   await api.moveSession(moving.project, moving.session.id, moveTo);
                   if (session === moving.session.id) go(paths.session(moveTo, moving.session.id));
                   setMoveTo('');
                 })}>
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
      {bulk && selecting && (
        <Confirm title={t('menu.deleteManyTitle', { n: picked.size })} body={t('menu.deleteManyBody', { n: picked.size })} confirm={t('menu.delete')} danger
                 onClose={() => setBulk(false)}
                 onConfirm={() => act(async () => {
                   const p = selecting;
                   for (const id of picked) await api.deleteSession(p, id);
                   if (session && picked.has(session)) go(paths.project(p));
                   setPicked(new Set());
                   setSelecting(null);
                 })} />
      )}
      {confirm && (confirm.session ? (
        <Confirm title={t('menu.deleteSessionTitle')} body={t('menu.deleteSessionBody', { name: confirm.session.title })} confirm={t('menu.delete')} danger
                 onClose={() => setConfirm(null)}
                 onConfirm={() => act(async () => {
                   await api.deleteSession(confirm.project, confirm.session!.id);
                   if (session === confirm.session!.id) go(paths.project(confirm.project));
                 })} />
      ) : (
        <Confirm title={t('menu.deleteProjectTitle')} body={t('menu.deleteProjectBody', { name: confirm.project })} confirm={t('menu.delete')} danger
                 typeToConfirm={confirm.project} onClose={() => setConfirm(null)}
                 onConfirm={() => act(async () => {
                   await api.deleteProject(confirm.project, confirm.project);
                   if (project === confirm.project) go(paths.projects());
                 })} />
      ))}

      <div className="side-foot">
        {tokenOpen && (
          <div className="token-row">
            <input ref={tokenRef} type="password" autoComplete="off" placeholder={t('settings.sideToken')}
                   aria-label={t('settings.sideToken')} value={tokenVal}
                   onChange={(e) => setTokenVal(e.target.value)}
                   onBlur={() => { token.set(tokenVal.trim()); onToken(); }} />
          </div>
        )}
        {engine === 'bad' && (
          <div className="foot-status" role="status"><span className="pill sm bad"><span className="dot" />{t('nav.offline')}</span><span className="hint">{t('nav.offlineHint')}</span></div>
        )}
        {account && (
          <button type="button" className="workspace-row" title={t('shell.workspace')} onClick={() => settingsAt(company ? 'team' : 'account')}>
            <span className="ws-mark" aria-hidden="true">{(company ?? t('shell.personal')).slice(0, 1).toUpperCase()}</span>
            <span className="profile-text">
              <span className="nm">{company ?? t('shell.personal')}</span>
              <small>{role ? t(`team.${role}` as Parameters<typeof t>[0]) : label}</small>
            </span>
            <Icon name="menu" size={13} />
          </button>
        )}
        <div className="foot-row">
          <div className="profile-wrap">
            <button className="profile-row" type="button" aria-haspopup="menu" aria-expanded={profileOpen}
                    onClick={() => setProfileOpen((o) => !o)}>
              <span className="avatar" aria-hidden="true">{account ? initials(account.name, account.email) : <Icon name="user" size={15} />}</span>
              <span className="profile-text">
                <span className="nm">{account ? (account.name || account.email) : 'CN Security'}</span>
                <small className={locked ? 'locked' : ''}>{account ? (company ?? label) : t('nav.settingsHelp')}</small>
              </span>
              <Icon name="up" size={14} />
            </button>
            {profileOpen && (
              <ProfileMenu onSettings={(tab) => { setProfileOpen(false); onOpenSettings(tab); }} onClose={() => setProfileOpen(false)} />
            )}
          </div>
          {needsToken && !tokenOpen && (
            <button className="icon-btn" type="button" aria-label={t('settings.sideEnterToken')}
                    onClick={() => { setTokenOpen(true); setTimeout(() => tokenRef.current?.focus(), 50); }}>
              <Icon name="settings" size={16} />
            </button>
          )}
        </div>
      </div>
    </aside>
  );
}
