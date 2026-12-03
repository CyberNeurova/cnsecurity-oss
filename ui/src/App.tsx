import { useCallback, useEffect, useMemo, useState } from 'react';
import { ApiError, api } from './api/client';
import type { AccountInfo, Me, ModeInfo, Profile, ProjectInfo, ProjectSession, SessionSummary } from './api/types';
import { FindingsPage } from './components/FindingsPage';
import { ProgramsPage } from './components/ProgramsPage';
import { MethodsPage } from './components/MethodsPage';
import { NewProject } from './components/NewProject';
import { Icon } from './components/Icon';
import { ModePage } from './components/ModePage';
import { ProjectHome } from './components/ProjectHome';
import { ProjectGraph } from './components/GraphView';
import { ProjectPicker } from './components/ProjectPicker';
import { SearchPalette } from './components/SearchPalette';
import { UpdateBanner } from './components/Updates';
import { Settings, SettingsPage, type SettingsTab } from './components/Settings';
import { TargetsPage } from './components/TargetsPage';
import { UpgradePage } from './components/UpgradePage';
import { Locked, PlanContext, planOf } from './lib/plan';
import { Onboarding } from './components/Onboarding';
import { SignIn } from './components/SignIn';
import { Welcome, hasModels, welcomeSeen } from './components/Welcome';
import { detectedLanguage, dismissSuggestion, hasChoice, keepDetected, locale, setLocale, suggestion, t } from './lib/i18n';
import { Sidebar } from './components/Sidebar';
import { TopBar } from './components/TopBar';
import { AskRoot } from './components/AskMenu';
import { Dashboard } from './components/Dashboard';
import { TriagePage } from './components/TriagePage';
import { TargetPage } from './components/TargetPage';
import { SessionView } from './components/session/SessionView';
import { settings } from './lib/settings';
import { go, lastProject, parseRoute, paths, type Route } from './lib/routes';
import { Logo } from './components/Logo';

const media = window.matchMedia('(prefers-color-scheme: dark)');
const readTheme = () => { try { return localStorage.getItem('cn.theme'); } catch { return null; } };
// The computer's own light or dark setting, until the person picks one
// (the top bar's button, or Settings → General, which can go back to "System").
const applyTheme = (override?: 'system' | 'light' | 'dark') => {
  if (override) {
    try { localStorage.setItem('cn.theme', override); } catch { /* private mode */ }
  }
  const choice = override ?? readTheme() ?? 'system';
  document.documentElement.dataset.theme = choice === 'light' ? 'light' : choice === 'dark' ? 'dark' : media.matches ? 'dark' : 'light';
  return document.documentElement.dataset.theme === 'dark';
};

function useTheme() {
  const [dark, setDark] = useState(() => applyTheme());
  useEffect(() => {
    settings.apply();
    // The computer switched (say, at sunset): follow it unless a choice is saved.
    const follow = () => setDark(applyTheme());
    media.addEventListener('change', follow);
    return () => media.removeEventListener('change', follow);
  }, []);
  const setTheme = (t: 'system' | 'light' | 'dark') => setDark(applyTheme(t));
  return { setTheme, dark, toggleTheme: () => setTheme(dark ? 'light' : 'dark') };
}

export function App() {
  const [route, setRoute] = useState<Route>(() => parseRoute(window.location.hash));
  const [projects, setProjects] = useState<ProjectInfo[] | null>(null);
  // The open project's sessions, and whose they are: a list from another
  // project never shows while this one's loads (it did, then swapped in).
  const [sessionsOf, setSessionsOf] = useState<{ project: string; list: SessionSummary[] } | null>(null);
  const [modes, setModes] = useState<ModeInfo[]>([]);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [engine, setEngine] = useState<'ok' | 'bad' | 'wait'>('wait');
  const [needsToken, setNeedsToken] = useState(false);
  const [needsSignIn, setNeedsSignIn] = useState(false);
  // Nothing is shown until the server has said whether this person is signed in.
  const [checked, setChecked] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [settingsTab, setSettingsTab] = useState<SettingsTab | undefined>();
  const [me, setMe] = useState<Me | null>(null);
  const [account, setAccount] = useState<AccountInfo | null>(null);
  const loadAccount = useCallback(() => { api.account().then(setAccount, () => {}); }, []);
  const plan = useMemo(() => planOf(me, account, loadAccount), [me, account, loadAccount]);
  const [suggest, setSuggest] = useState<{ code: string; name: string } | null>(null);
  const [detectedLang, setDetectedLang] = useState(detectedLanguage);
  const signedOut = new URLSearchParams(window.location.search).has('signedout');
  const [searchOpen, setSearchOpen] = useState(false);
  const [navOpen, setNavOpen] = useState(false);
  const [sideOpen, setSideOpen] = useState(() => {
    try { return localStorage.getItem('cn.sideOpen') !== '0'; } catch { return true; }
  });
  const toggleSide = () => setSideOpen((o) => {
    const v = !o;
    try { localStorage.setItem('cn.sideOpen', v ? '1' : '0'); } catch { /* private mode */ }
    return v;
  });
  const [all, setAll] = useState<ProjectSession[]>([]);
  const [allLoaded, setAllLoaded] = useState(false);
  const [openFindings, setOpenFindings] = useState(0);
  const [toTriage, setToTriage] = useState(0);
  const { setTheme, dark, toggleTheme } = useTheme();
  const project = route.name === 'project' || route.name === 'session' || route.name === 'graph' ? route.project : null;
  const sessions: SessionSummary[] | null = project && sessionsOf?.project === project ? sessionsOf.list : project ? null : [];

  useEffect(() => {
    const onHash = () => { setRoute(parseRoute(window.location.hash)); setNavOpen(false); window.scrollTo(0, 0); };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); setSearchOpen((o) => !o); }
      else if (e.key === 'Escape') setNavOpen(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const loadAll = useCallback(async () => {
    try { setAll(await api.allSessions()); } catch { /* the per-project list still works */ }
    setAllLoaded(true);
    try {
      const f = await api.allFindings();
      setOpenFindings(f.filter((x) => (x.severity ?? '').toLowerCase() !== 'info' && x.proof?.state === 'verified' && (!x.state || x.state === 'new' || x.state === 'open' || x.state === 'regressed')).length);
      // Waiting for a person's call (Triage).
      setToTriage(f.filter((x) => (x.severity ?? '').toLowerCase() !== 'info' && (!x.status || x.status === 'new')).length);
    } catch { /* leave the count */ }
  }, []);

  useEffect(() => {
    loadAll();
    const t = window.setInterval(loadAll, 15_000);
    return () => window.clearInterval(t);
  }, [loadAll]);

  const loadProjects = useCallback(async () => {
    try {
      setProjects(await api.projects());
      setNeedsToken(false);
      setNeedsSignIn(false);
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        // A server with CyberNeurova sign-in: sign in there, then come back.
        const who = await api.me().catch(() => null);
        if (who) setMe(who);
        if (who?.signin_enabled && !who.local) {
          setNeedsSignIn(true);
          return;
        }
        setNeedsToken(true);
      }
      setProjects((p) => p ?? []);
    } finally {
      setChecked(true);
    }
  }, []);

  const loadSessions = useCallback(async () => {
    if (!project) return setSessionsOf(null);
    const list = await api.sessions(project).catch(() => [] as SessionSummary[]);
    setSessionsOf({ project, list });
  }, [project]);

  useEffect(() => {
    api.health().then(() => setEngine('ok'), () => setEngine('bad'));
    api.me().then((m) => { setMe(m); if (m.signin_enabled && !m.local && m.account) loadAccount(); }, () => {});
    api.modes().then(setModes, () => {});
    api.profiles().then(setProfiles, () => {});
    loadProjects();
  }, [loadProjects]);

  useEffect(() => {
    // loadProjects can itself answer 401 and fire this again: one at a time, and not
    // again at once, or a signed-out page would call the server without end.
    let busy = false;
    let last = 0;
    const handler = () => {
      if (busy || Date.now() - last < 10_000) return;
      busy = true;
      void loadProjects().finally(() => { busy = false; last = Date.now(); });
    };
    window.addEventListener('cn:unauthorized', handler);
    return () => window.removeEventListener('cn:unauthorized', handler);
  }, [loadProjects]);

  useEffect(() => {
    loadSessions();
    if (project) lastProject.set(project);
    const t = window.setInterval(loadSessions, 10_000);
    return () => window.clearInterval(t);
  }, [loadSessions, project]);

  // The start page is the Dashboard; with no project yet, making one.
  useEffect(() => {
    if (route.name !== 'start' || projects === null) return;
    go(projects.length ? paths.dashboard() : paths.newProject());
  }, [route, projects]);

  const changed = useCallback(() => { loadSessions(); loadProjects(); loadAll(); }, [loadSessions, loadProjects, loadAll]);
  const known = project && projects ? projects.some((p) => p.name === project) : true;

  useEffect(() => { if (account?.account_type) setSuggest(suggestion(account.country)); }, [account?.account_type, account?.country]);
  // A language saved to the account follows the person to a new device.
  useEffect(() => {
    if (account?.locale && !hasChoice() && account.locale !== locale()) setLocale(account.locale);
  }, [account?.locale]);

  const openSettings = (tab?: SettingsTab) => { setSettingsTab(tab); setSettingsOpen(true); };

  // The app on a computer, opened with no model connected yet: start there.
  const [welcome, setWelcome] = useState(false);
  useEffect(() => {
    if (me?.local && !welcomeSeen()) hasModels().then((ok) => { if (!ok) setWelcome(true); }, () => {});
  }, [me?.local]);
  // Signing in finishes in the person's browser: look again now and then while signed out.
  const signedIn = !!me?.account;
  useEffect(() => {
    if (!me?.local || !me.signin_enabled || signedIn) return;
    const look = () => { api.me().then((m) => { if (m.account) setMe(m); }, () => {}); };
    const timer = window.setInterval(look, 3000);
    window.addEventListener('focus', look);
    return () => { window.clearInterval(timer); window.removeEventListener('focus', look); };
  }, [me?.local, me?.signin_enabled, signedIn]);

  // An update in progress: runs are paused and carry on by themselves.
  const [updating, setUpdating] = useState(false);
  useEffect(() => {
    const check = () => api.notice().then((n) => setUpdating(!!n.maintenance)).catch(() => {});
    check();
    const timer = window.setInterval(check, 15_000);
    return () => window.clearInterval(timer);
  }, []);

  if (!checked) return <div className="signed-out" aria-busy="true" />;
  if (needsSignIn) return <SignIn signedOut={signedOut} />;

  // First visit after signing in: individual or company (and any invites).
  if (account && !account.account_type && me?.account) {
    return <PlanContext.Provider value={plan}><Onboarding account={account} onDone={(a) => { setAccount(a); loadProjects(); }} /></PlanContext.Provider>;
  }

  if (welcome) {
    return <PlanContext.Provider value={plan}><Welcome onDone={() => setWelcome(false)} /></PlanContext.Provider>;
  }

  return (
    <PlanContext.Provider value={plan}>
    <AskRoot project={project && known ? project : projects?.[0]?.name ?? null}>
    <div className={'app' + (navOpen ? ' nav-open' : '') + (!sideOpen ? ' side-off' : '')}>
      <header className="m-bar">
        <button type="button" className="icon-btn" aria-label={t('projects.openMenu')} aria-expanded={navOpen} onClick={() => setNavOpen(true)}>
          <Icon name="menu" size={18} />
        </button>
        <span className="brand"><Logo size={20} />CN Security</span>
        <span className="spacer" />
        <button type="button" className="icon-btn" aria-label={t(dark ? 'shell.toLight' : 'shell.toDark')} title={t(dark ? 'shell.toLight' : 'shell.toDark')} onClick={toggleTheme}>
          <Icon name={dark ? 'sun' : 'moon'} size={17} />
        </button>
        <button type="button" className="icon-btn" aria-label={t('projects.search')} onClick={() => setSearchOpen(true)}><Icon name="search" size={17} /></button>
      </header>
      {navOpen && <div className="nav-scrim" onClick={() => setNavOpen(false)} />}
      <Sidebar route={route} projects={projects ?? []} project={project} sessions={sessions ?? []} sessionsLoading={sessions === null}
               session={route.name === 'session' ? route.session : null} all={all} openFindings={openFindings} toTriage={toTriage}
               engine={engine} needsToken={needsToken}
               onToken={loadProjects} onChanged={changed} onOpenSettings={openSettings}
               onSearch={() => { setNavOpen(false); setSearchOpen(true); }}
               onClose={() => setNavOpen(false)} />
      <Settings open={settingsOpen} tab={settingsTab} onClose={() => setSettingsOpen(false)} onTheme={setTheme} />
      <SearchPalette open={searchOpen} onClose={() => setSearchOpen(false)} projects={projects ?? []} all={all} />
      <main className="main">
        <TopBar route={route} sessions={sessions ?? []} all={all} dark={dark} onToggleTheme={toggleTheme}
                onToggleSide={toggleSide} />
        {updating && (
          <div className="lock-banner"><div className="upgrade-note compact lang-note" role="status">
            <Icon name="refresh" size={15} /><span>{t('notice.maintenance')}</span>
          </div></div>
        )}
        <UpdateBanner />
        {detectedLang && (
          <div className="lock-banner"><div className="upgrade-note compact lang-note" role="note">
            <Icon name="globe" size={15} /><span>{t('lang.detected', { language: detectedLang.name })}</span>
            <button type="button" className="btn small outline" onClick={() => setLocale('en', me?.account ? api.setLocale : undefined)}>{t('lang.useEnglish')}</button>
            <button type="button" className="btn small" onClick={() => { keepDetected(); if (me?.account) api.setLocale(detectedLang.code).catch(() => {}); setDetectedLang(null); }}>{t('lang.ok')}</button>
          </div></div>
        )}
        {suggest && (
          <div className="lock-banner"><div className="upgrade-note compact lang-note" role="note">
            <Icon name="globe" size={15} /><span>{t('lang.suggest', { language: suggest.name })}</span>
            <button type="button" className="btn small outline" onClick={() => { dismissSuggestion(); setSuggest(null); }}>{t('lang.keep')}</button>
            <button type="button" className="btn small" onClick={() => setLocale(suggest.code, me?.account ? api.setLocale : undefined)}>{t('lang.switch')}</button>
          </div></div>
        )}
        {plan.locked && <UpgradePage onSettings={(tab) => openSettings(tab)} />}
        {!plan.locked && <>
        {route.name === 'triage' && <TriagePage onChanged={loadAll} />}
        {route.name === 'dashboard' && <Dashboard all={all} projects={projects ?? []} loading={!allLoaded} />}
        {route.name === 'settings' && <SettingsPage key={route.tab} tab={route.tab} onTheme={setTheme} />}
        {route.name === 'targets' && <TargetsPage all={all} />}
        {route.name === 'target' && <TargetPage key={route.host} host={route.host} all={all} onChanged={changed} />}
        {route.name === 'mode' && <ModePage mode={route.mode} modes={modes} all={all} loading={!allLoaded} projects={projects ?? []} onChanged={changed} />}
        {route.name === 'findings' && <FindingsPage />}
        {route.name === 'methods' && <MethodsPage />}
        {route.name === 'programs' && <ProgramsPage open={route.platform && route.handle ? { platform: route.platform, handle: route.handle } : null} onOpenProject={async (name) => { await loadProjects(); go(paths.project(name)); }} />}
        {route.name === 'newProject' && (
          <Locked note={false}><NewProject first={(projects ?? []).length === 0} onCreated={async (name) => { await loadProjects(); go(paths.project(name)); }} /></Locked>
        )}
        {route.name === 'projects' && (
          <ProjectPicker projects={projects ?? []} onCreated={(name) => { loadProjects(); go(paths.project(name)); }} />
        )}
        {project && !known && (
          <div className="narrow"><div className="card empty"><strong>{t('projects.noFolder', { project })}</strong>{t('projects.pickAnother')}</div></div>
        )}
        {route.name === 'project' && known && (
          <ProjectHome key={route.project + (route.mode ?? '')} project={route.project} sessions={sessions} modes={modes}
                       profiles={profiles} mode={route.mode} tab={route.tab ?? 'overview'} onStarted={changed} />
        )}
        {route.name === 'graph' && known && <ProjectGraph key={route.project} project={route.project} />}
        {route.name === 'session' && known && (
          <SessionView key={route.project + '/' + route.session} project={route.project} id={route.session} modes={modes} onChanged={changed} initialTab={route.tab} />
        )}
        </>}
      </main>
    </div>
    </AskRoot>
    </PlanContext.Provider>
  );
}
