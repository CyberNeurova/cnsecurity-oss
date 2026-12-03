import type { ModeId } from '../api/types';
import type { SettingsTab } from '../components/Settings';

export type Route =
  | { name: 'start' }
  | { name: 'dashboard' }
  | { name: 'triage' }
  | { name: 'settings'; tab: SettingsTab }
  | { name: 'projects' }
  | { name: 'newProject' }
  | { name: 'findings' }
  | { name: 'programs'; platform?: string; handle?: string }
  | { name: 'targets' }
  | { name: 'target'; host: string }
  | { name: 'methods' }
  | { name: 'mode'; mode: ModeId }
  | { name: 'project'; project: string; mode?: ModeId; tab?: ProjectTab }
  | { name: 'graph'; project: string }
  | { name: 'session'; project: string; session: string; tab?: string };

/** The project page's tabs. */
export const PROJECT_TABS = ['overview', 'sessions', 'findings', 'chains', 'code', 'assets', 'reports'] as const;
export type ProjectTab = (typeof PROJECT_TABS)[number];
const asTab = (s: string | undefined): ProjectTab | undefined => (PROJECT_TABS as readonly string[]).includes(s ?? '') ? (s as ProjectTab) : undefined;

const MODES: readonly string[] = ['security', 'research'];
// Old links to Offensive or Defensive land on Security testing.
const asMode = (s: string | undefined): ModeId | undefined =>
  s === 'offensive' || s === 'defensive' ? 'security' : s && MODES.includes(s) ? (s as ModeId) : undefined;

export function parseRoute(hash: string): Route {
  const parts = hash.replace(/^#\/?/, '').split('/').filter(Boolean).map((p) => {
    try { return decodeURIComponent(p); } catch { return p; }
  });
  if (parts[0] === 'projects') return { name: 'projects' };
  if (parts[0] === 'dashboard') return { name: 'dashboard' };
  if (parts[0] === 'triage') return { name: 'triage' };
  if (parts[0] === 'settings') return { name: 'settings', tab: (parts[1] || 'general') as SettingsTab };
  if (parts[0] === 'new') return { name: 'newProject' };
  if (parts[0] === 'findings') return { name: 'findings' };
  if (parts[0] === 'programs') return parts[1] && parts[2] ? { name: 'programs', platform: parts[1], handle: parts[2] } : { name: 'programs' };
  if (parts[0] === 'targets') return { name: 'targets' };
  if (parts[0] === 'target' && parts[1]) return { name: 'target', host: parts[1] };
  if (parts[0] === 'methods') return { name: 'methods' };
  if (parts[0] === 'mode' && asMode(parts[1])) return { name: 'mode', mode: asMode(parts[1])! };
  if (parts[0] === 'p' && parts[1]) {
    if (parts[2] === 's' && parts[3]) return { name: 'session', project: parts[1], session: parts[3], tab: parts[4] };
    if (parts[2] === 't' && asTab(parts[3])) return { name: 'project', project: parts[1], tab: asTab(parts[3]) };
    if (parts[2] === 'graph') return { name: 'graph', project: parts[1] };
    if (parts[2] === 'new') return { name: 'project', project: parts[1], mode: asMode(parts[3]) };
    return { name: 'project', project: parts[1] };
  }
  return { name: 'start' };
}

const enc = encodeURIComponent;
export const paths = {
  projects: () => '#/projects',
  dashboard: () => '#/dashboard',
  triage: () => '#/triage',
  settings: (tab: SettingsTab) => `#/settings/${tab}`,
  newProject: () => '#/new',
  findings: () => '#/findings',
  programs: () => '#/programs',
  program: (platform: string, handle: string) => `#/programs/${enc(platform)}/${enc(handle)}`,
  targets: () => '#/targets',
  target: (host: string) => `#/target/${enc(host)}`,
  methods: () => '#/methods',
  mode: (m: ModeId) => `#/mode/${m}`,
  project: (p: string, mode?: ModeId) => `#/p/${enc(p)}` + (mode ? `/new/${mode}` : ''),
  session: (p: string, s: string, tab?: string) => `#/p/${enc(p)}/s/${enc(s)}` + (tab ? `/${tab}` : ''),
  projectTab: (p: string, tab: ProjectTab) => tab === 'overview' ? `#/p/${enc(p)}` : `#/p/${enc(p)}/t/${tab}`,
  graph: (p: string) => `#/p/${enc(p)}/graph`,
};

export const go = (hash: string) => {
  if (window.location.hash === hash) window.dispatchEvent(new HashChangeEvent('hashchange'));
  else window.location.hash = hash;
};

/** To the box that starts a session in a project, ready to type in (it can be
 * below a long brief, and the page may still be loading: look a few times). */
export const goNewSession = (project: string) => {
  go(paths.project(project));
  let tries = 0;
  const look = () => {
    const box = document.querySelector<HTMLTextAreaElement>('.composer textarea.ask');
    if (!box) { if (++tries < 20) window.setTimeout(look, 100); return; }
    box.scrollIntoView({ block: 'center', behavior: 'smooth' });
    box.focus({ preventScroll: true });
  };
  window.setTimeout(look, 60);
};

const LAST_PROJECT = 'cn.project';
export const lastProject = {
  get: () => { try { return localStorage.getItem(LAST_PROJECT); } catch { return null; } },
  set: (name: string) => { try { localStorage.setItem(LAST_PROJECT, name); } catch { /* private mode */ } },
};
