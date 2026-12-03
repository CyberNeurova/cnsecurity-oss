import { useEffect, useRef, useState } from 'react';
import type { ProjectSession, SessionSummary } from '../api/types';
import { ago } from '../lib/format';
import { t } from '../lib/i18n';
import { usePlan } from '../lib/plan';
import { go, paths, type Route } from '../lib/routes';
import { Icon } from './Icon';
import { Menu, type MenuItem } from './Menu';
import { PLATFORM } from './Sidebar';

/** One step of the breadcrumb: a link, or (the last) the page itself. */
type Crumb = { label: string; href?: string };

const MODE_LABEL = { security: 'nav.security', research: 'nav.research' } as const;
const PLATFORM_LABEL = { models: 'set.models', usage: 'set.usage', notifications: 'set.notifications', billing: 'set.billing', general: 'set.general' } as const;

/** Where the page sits: workspace › project › session, or workspace › page. */
function crumbs(route: Route, workspace: string, sessions: SessionSummary[]): Crumb[] {
  const ws: Crumb = { label: workspace, href: paths.projects() };
  switch (route.name) {
    case 'mode': return [ws, { label: t(MODE_LABEL[route.mode === 'research' ? 'research' : 'security']) }];
    case 'findings': return [ws, { label: t('nav.findings') }];
    case 'dashboard': return [ws, { label: t('dash.title') }];
    case 'triage': return [ws, { label: t('triage.title') }];
    case 'settings': {
      const label = PLATFORM_LABEL[route.tab as keyof typeof PLATFORM_LABEL];
      return [ws, { label: t('shell.platform') }, ...(label ? [{ label: t(label) }] : [])];
    }
    case 'programs': return route.handle
      ? [ws, { label: t('nav.programs'), href: paths.programs() }, { label: route.handle }]
      : [ws, { label: t('nav.programs') }];
    case 'targets': return [ws, { label: t('nav.targets') }];
    case 'target': return [ws, { label: t('nav.targets'), href: paths.targets() }, { label: route.host }];
    case 'methods': return [ws, { label: t('methods.nav') }];
    case 'projects': return [ws, { label: t('nav.projects') }];
    case 'newProject': return [ws, { label: t('projects.np.title') }];
    case 'project': return [ws, { label: route.project }];
    case 'graph': return [ws, { label: route.project, href: paths.project(route.project) }, { label: t('graph.title') }];
    case 'session': {
      const title = sessions.find((s) => s.id === route.session)?.title ?? '…';
      return [ws, { label: route.project, href: paths.project(route.project) }, { label: title }];
    }
    default: return [ws];
  }
}

export function TopBar({ route, sessions, all, dark, onToggleTheme, onToggleSide }: {
  route: Route;
  /** The open project's sessions (for the session's title). */
  sessions: SessionSummary[];
  /** Every session, to count those waiting for the person. */
  all: ProjectSession[];
  /** The page shows dark now; the button switches to the other. */
  dark: boolean;
  onToggleTheme: () => void;
  onToggleSide: () => void;
}) {
  const { account } = usePlan();
  const workspace = account?.company?.kind === 'company' ? account.company.name : t('shell.personal');
  const list = crumbs(route, workspace, sessions);
  return (
    <header className="topbar">
      <button type="button" className="icon-btn" aria-label={t('shell.toggleSide')} title={t('shell.toggleSide')} onClick={onToggleSide}>
        <Icon name="panel" size={15} />
      </button>
      <nav className="crumbs" aria-label={t('shell.where')}>
        {list.map((c, i) => (
          <span key={i} className="crumb">
            {i > 0 && <Icon name="arrow" size={11} />}
            {c.href && i < list.length - 1
              ? <a href={c.href}>{c.label}</a>
              : <span aria-current={i === list.length - 1 ? 'page' : undefined}>{c.label}</span>}
          </span>
        ))}
      </nav>
      <span className="spacer" />
      <NavMenus route={route} />
      <button type="button" className="icon-btn" aria-label={t(dark ? 'shell.toLight' : 'shell.toDark')}
              title={t(dark ? 'shell.toLight' : 'shell.toDark')} onClick={onToggleTheme}>
        <Icon name={dark ? 'sun' : 'moon'} size={15} />
      </button>
      <Bell all={all} />
    </header>
  );
}

const SEEN = 'cn.bell.seen';
const DAY = 86_400;
const now = () => Math.floor(Date.now() / 1000);
function seenAt(): number {
  try { return Number(localStorage.getItem(SEEN)) || 0; } catch { return 0; }
}

/** The bell: runs waiting for the person, runs going, and runs that ended since
 * they last looked. A click opens the list; a row opens its session. */
function Bell({ all }: { all: ProjectSession[] }) {
  const [open, setOpen] = useState(false);
  const [seen, setSeen] = useState(seenAt);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const down = (e: MouseEvent) => { if (!box.current?.contains(e.target as Node)) setOpen(false); };
    const key = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false); };
    document.addEventListener('mousedown', down);
    document.addEventListener('keydown', key);
    return () => { document.removeEventListener('mousedown', down); document.removeEventListener('keydown', key); };
  }, [open]);

  const live = all.filter((s) => !s.archived);
  const waiting = live.filter((s) => (s.waiting ?? 0) > 0);
  const running = live.filter((s) => s.status === 'running' && !(s.waiting ?? 0));
  const ended = live.filter((s) => ['done', 'failed', 'interrupted', 'paused'].includes(s.status) && s.updated > now() - DAY)
    .sort((a, b) => b.updated - a.updated).slice(0, 8);
  const unread = ended.filter((s) => s.updated > seen);
  const count = waiting.length + unread.length;
  const markRead = () => {
    const t0 = now();
    try { localStorage.setItem(SEEN, String(t0)); } catch { /* private mode: read for this visit */ }
    setSeen(t0);
  };
  const openSession = (s: ProjectSession) => { setOpen(false); go(paths.session(s.project, s.id)); };
  const statusLabel = (s: ProjectSession) => (s.status === 'failed' ? t('bell.statusFailed') : s.status === 'done' ? t('bell.statusDone') : t('bell.statusStopped'));
  const row = (s: ProjectSession, note: string, tone: string, dot = false) => (
    <li key={s.project + '/' + s.id}>
      <button type="button" className="bell-row" onClick={() => openSession(s)}>
        <span className={'bell-ic ' + tone}><Icon name={tone === 'warn' ? 'shield' : tone === 'run' ? 'wait' : tone === 'bad' ? 'bad' : 'ok'} size={12} spin={tone === 'run'} /></span>
        <span className="bell-txt"><b>{s.title}</b><small>{s.project} · {note}</small></span>
        {dot && <span className="bell-dot" aria-hidden="true" />}
      </button>
    </li>
  );
  const label = count ? t('shell.waiting', { n: count }) : t('shell.waitingNone');
  return (
    <div className="bell-wrap" ref={box}>
      <button type="button" className={'icon-btn bell' + (waiting.length ? ' on' : '')} aria-label={label} title={label}
              aria-haspopup="true" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
        <Icon name="bell" size={15} />
        {count > 0 && <span className="bell-n">{count}</span>}
      </button>
      {open && (
        <div className="bell-menu" role="dialog" aria-label={t('bell.title')}>
          <header><b>{t('bell.title')}</b>{unread.length > 0 && <button type="button" className="link-btn" onClick={markRead}>{t('bell.markRead')}</button>}</header>
          {waiting.length + running.length + ended.length === 0 && <p className="hint bell-none">{t('bell.none')}</p>}
          {waiting.length > 0 && <><p className="sec-label">{t('bell.waiting')}</p><ul>{waiting.map((s) => row(s, t('bell.approve', { n: s.waiting ?? 0 }), 'warn'))}</ul></>}
          {running.length > 0 && <><p className="sec-label">{t('bell.running')}</p><ul>{running.map((s) => row(s, s.busy?.doing ?? ago(s.updated), 'run'))}</ul></>}
          {ended.length > 0 && <><p className="sec-label">{t('bell.recent')}</p><ul>{ended.map((s) => row(s, `${statusLabel(s)} · ${ago(s.updated)}`, s.status === 'failed' ? 'bad' : 'ok', s.updated > seen))}</ul></>}
          <footer><a href={paths.settings('notifications')} onClick={() => setOpen(false)}><Icon name="settings" size={13} />{t('bell.settings')}</a></footer>
        </div>
      )}
    </div>
  );
}

/** Intelligence and Platform, as menus in the top bar. */
function NavMenus({ route }: { route: Route }) {
  const { me } = usePlan();
  const [open, setOpen] = useState<{ which: 'intel' | 'platform'; x: number; y: number } | null>(null);
  const intel: MenuItem[] = [
    { label: t('nav.programs'), icon: 'globe', onSelect: () => go(paths.programs()) },
    { label: t('nav.targets'), icon: 'target', onSelect: () => go(paths.targets()) },
    { label: t('methods.nav'), icon: 'book', onSelect: () => go(paths.methods()) },
  ];
  const platform: MenuItem[] = PLATFORM
    .filter(([tab]) => (tab !== 'billing' || (me && !me.local)) && (tab !== 'models' || me?.own_keys !== false))
    .map(([tab, icon, label]) => ({ label: t(label), icon, onSelect: () => go(paths.settings(tab)) }));
  const inIntel = route.name === 'programs' || route.name === 'targets' || route.name === 'target' || route.name === 'methods';
  const inPlatform = route.name === 'settings';
  const button = (which: 'intel' | 'platform', label: string, on: boolean) => (
    <button type="button" className={'top-menu' + (on ? ' on' : '')} aria-haspopup="menu" aria-expanded={open?.which === which}
            onClick={(e) => {
              if (open?.which === which) return setOpen(null);
              const r = e.currentTarget.getBoundingClientRect();
              setOpen({ which, x: r.left, y: r.bottom + 4 });
            }}>
      {label}<Icon name="down" size={12} />
    </button>
  );
  return (
    <nav className="top-menus" aria-label={t('settings.sideNav')}>
      {button('intel', t('shell.intelligence'), inIntel)}
      {button('platform', t('shell.platform'), inPlatform)}
      {open && <Menu x={open.x} y={open.y} label={open.which === 'intel' ? t('shell.intelligence') : t('shell.platform')}
                     items={open.which === 'intel' ? intel : platform} onClose={() => setOpen(null)} />}
    </nav>
  );
}
