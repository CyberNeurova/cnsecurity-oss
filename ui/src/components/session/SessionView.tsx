import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ApiError, api } from '../../api/client';
import type { CardAnswer, Finding, ModeInfo, ProjectAssets, Session, TrafficRow, Usage, ViewInfo, ViewRef } from '../../api/types';
import { pretty, targetLabel, isDismissed, isInfo, isProven } from '../../lib/format';
import { t } from '../../lib/i18n';
import { MODE_ICON, STATUS, asShownMode, runModeLabel } from '../../lib/modes';
import type { RunModeId } from '../../api/types';
import { openAsks } from '../../state/mission';
import { useRuns } from '../../state/useRuns';
import { Icon, type IconName } from '../Icon';
import { RunBrowser } from '../Link';
import { MoreMenu } from '../MoreMenu';
import { Findings, InfoReview } from '../mission/Findings';
import { Report } from '../mission/Report';
import { OpenFile } from '../FileRef';
import { withCode, type ReportBrief, type ReportInput } from '../../lib/printReport';
import { Grip, useStoredSize } from '../Grip';
import { designWidth, rem } from '../../lib/scale';
import { useScrollEdges } from '../../lib/useScrollEdges';
import { Activity } from './Activity';
import { BrowserPanel, hasBrowserPage } from './BrowserPanel';
import { CodeTab, type FileAnswer } from './CodeTab';
import { RunComposer, type Attaching, type RailContext, type Talk } from './RunComposer';
import { useStoredState } from '../../lib/stored';
import { SectionChat, sectionKey, type ViewAnswer } from './ViewAnswers';
import { ReviewTab, codeSpot } from './ReviewTab';
import { FileTreeGraph } from './FileTreeGraph';

/** The Graph tab's built-in file tree, beside the project graph and agents' views. */
const FILE_TREE = '__file-tree';
import { describeFinding, joinItems, type ViewData } from '../../lib/viewdata';
import { SessionPane } from './SessionPane';
import { TrafficTab } from './TrafficTab';
import { ViewsTab } from './ViewsTab';
import { ViewActionsContext, type ViewActions } from '../views/context';
import { SkeletonThread } from '../Skeleton';
import { GraphView } from '../GraphView';
import { useAskHandler } from '../AskMenu';

type Tab = 'activity' | 'graph' | 'traffic' | 'findings' | 'review' | 'info' | 'code' | 'report';

const TABS: Array<{ key: Tab; name: () => string; icon: IconName }> = [
  { key: 'activity', name: () => t('session.tabActivity'), icon: 'activity' },
  { key: 'graph', name: () => t('graph.title'), icon: 'graph' },
  { key: 'traffic', name: () => t('session.tabTraffic'), icon: 'globe' },
  { key: 'findings', name: () => t('session.tabFindings'), icon: 'flag' },
  { key: 'review', name: () => t('review.title'), icon: 'code' },
  { key: 'info', name: () => t('findings.infoTab'), icon: 'info' },
  { key: 'code', name: () => t('files.tab'), icon: 'code' },
  { key: 'report', name: () => t('session.tabReport'), icon: 'doc' },
];

type SidePane = 'session' | 'browser' | 'chat';
const PANE_KEY = 'cn.sidePane';

function RunReport({ project, run, over, input }: { project: string; run: string; over: boolean; input: (narrative: string | null, brief: ReportBrief | null) => ReportInput }) {
  const [report, setReport] = useState<string | null>(null);
  useEffect(() => {
    setReport(null);
    if (!over) return;
    api.report(project, run).then((r) => setReport(r.trim() ? r : null), () => setReport(null));
  }, [project, run, over]);
  // The cover is reviewed against the run's record first; without it the report still goes out.
  return <Report report={report} over={over} input={async () => withCode(project, run, input(report, await api.reportBrief(project, run).catch(() => null)))} />;
}

export function SessionView({ project, id, modes, onChanged, initialTab }: {
  project: string;
  id: string;
  modes: ModeInfo[];
  onChanged: () => void;
  /** Open on this tab (a link to a session's report). */
  initialTab?: string;
}) {
  const [session, setSession] = useState<Session | null>(null);
  const [missing, setMissing] = useState(false);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [tab, setTab] = useState<Tab>(() => (TABS.some((x) => x.key === initialTab) ? initialTab as Tab : 'activity'));
  // A link to another tab of this same session opens it (the view stays mounted).
  useEffect(() => { if (TABS.some((x) => x.key === initialTab)) setTab(initialTab as Tab); }, [initialTab]);
  const [runSel, setRunSel] = useState<string | null>(null);
  const [railOpen, setRailOpen] = useState(() => designWidth() >= 1100);
  const [paneFocus, setPaneFocus] = useState<{ card: 'engagement'; at: number } | null>(null);
  const [sideTab, setSideTabState] = useState<SidePane>(() => {
    try { return localStorage.getItem(PANE_KEY) === 'browser' ? 'browser' : 'session'; } catch { return 'session'; }
  });
  const setSideTab = useCallback((pane: SidePane) => {
    setSideTabState(pane);
    try { localStorage.setItem(PANE_KEY, pane); } catch { /* private mode */ }
  }, []);
  // What the person is writing here stays until they send it or clear it.
  const [draft, setDraft] = useStoredState(`cn.draft.${project}.${id}`, '', (v) => !v);
  const [context, setContext] = useState<RailContext | null>(null);
  const [usage, setUsage] = useState<Map<string, Usage>>(new Map());
  const [talk, setTalk] = useState<Talk>('ask');
  const [sending, setSending] = useState(false);
  const [sendError, setSendError] = useState('');
  const [stopError, setStopError] = useState('');
  const sendingRef = useRef(false);
  const [railW, setRailW] = useStoredSize('cn.railW', 340, 280, 640);
  const [savedViews, setSavedViews] = useState<ViewInfo[]>([]);
  const [viewSel, setViewSel] = useState<string | null>(null);
  const [codeOpen, setCodeOpen] = useState<{ path: string; line: number | null; nonce: number } | null>(null);
  const [trafficFocus, setTrafficFocus] = useState<{ n: number; nonce: number } | null>(null);
  const [tabsRef, tabEdges] = useScrollEdges<HTMLDivElement>();

  const load = useCallback(async () => {
    try {
      setSession(await api.session(project, id));
      setMissing(false);
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) setMissing(true);
    }
  }, [project, id]);
  const loadFindings = useCallback(() => {
    api.findings(project).then(setFindings, () => {});
    api.projectUsage(project).then((u) => setUsage(new Map(u.runs.map((r) => [r.run, r.usage]))), () => {});
  }, [project]);

  useEffect(() => {
    setSession(null);
    setRunSel(null);
    load();
    loadFindings();
  }, [load, loadFindings]);

  const turns = session?.turns ?? [];
  const storeOf = useRuns(project, turns);
  const last = turns[turns.length - 1];
  // A link opened in the run's browser: the server checks it against the run's scope.
  const [linkNote, setLinkNote] = useState<{ text: string; bad: boolean } | null>(null);
  const openLink = useCallback((url: string) => {
    if (!last) return;
    setLinkNote({ text: t('session.openingLink', { url }), bad: false });
    api.openInRunBrowser(project, last.run, url).then(
      () => { setLinkNote(null); setRailOpen(true); setSideTab('browser'); },
      (e) => setLinkNote({ text: (e as Error).message, bad: true }),
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [project, last?.run, setSideTab]);
  const lastStore = last ? storeOf(last.run) : undefined;
  const running = Boolean(last && last.status === 'running' && !lastStore?.state.outcome);

  // What recon has found in the project: the Recon tab's map and charts.
  const [assets, setAssets] = useState<ProjectAssets | null>(null);
  const loadAssets = useCallback(() => { api.assets(project).then(setAssets, () => {}); }, [project]);
  useEffect(() => { setAssets(null); loadAssets(); }, [loadAssets]);

  // While a run goes: refresh the session (status, title), the project's findings and its assets.
  useEffect(() => {
    if (!running) return;
    const t = window.setInterval(() => { load(); loadFindings(); loadAssets(); }, 5000);
    return () => window.clearInterval(t);
  }, [running, load, loadFindings, loadAssets]);

  // A card waiting for a person is answered in the activity, where it appears.
  const waitingOn = openAsks(lastStore?.state).length;
  useEffect(() => { if (waitingOn > 0) setTab('activity'); }, [waitingOn]);
  // The agent handed the browser over to sign in: open the Browser panel.
  const handOff = openAsks(lastStore?.state).some((a) => a.tool === 'Browser');
  useEffect(() => { if (handOff) { setRailOpen(true); setSideTab('browser'); } }, [handOff]); // eslint-disable-line react-hooks/exhaustive-deps

  const answer = useCallback(async (run: string, card: string, body: CardAnswer) => {
    await api.answerCard(project, run, card, body);
  }, [project]);

  const outcome = lastStore?.state.outcome;
  const liveTitle = lastStore?.state.title;
  useEffect(() => {
    if (!outcome && !liveTitle) return;
    load();
    loadFindings();
    onChanged();
  }, [outcome, liveTitle, load, loadFindings, onChanged]);

  // The model the next message or resume runs on, kept per session in this browser.
  const [model, setModel] = useStoredState<string | null>(`cn.model.${project}.${id}`, null, (v) => !v);
  const modelRef = useRef(model);
  modelRef.current = model;
  const post = useCallback(async (text: string) => {
    if (sendingRef.current) return false;
    sendingRef.current = true;
    setSending(true);
    setSendError('');
    try {
      const started = await api.followUp(project, id, text, modelRef.current);
      setSession(started.session);
      setRunSel(null);
      setTab('activity');
      onChanged();
      return true;
    } catch (err) {
      setSendError((err as Error).message);
      return false;
    } finally {
      sendingRef.current = false;
      setSending(false);
    }
  }, [project, id, onChanged]);

  const resume = useCallback(async () => {
    setSendError('');
    try {
      const started = await api.resumeSession(project, id, modelRef.current);
      setSession(started.session);
      setRunSel(null);
      setTab('activity');
      onChanged();
    } catch (err) {
      setSendError((err as Error).message);
    }
  }, [project, id, onChanged]);

  // Files and a section going with the next message. Files are saved in the
  // project's `attachments/` as soon as they're added; the message names them.
  // Kept like the draft. A file still uploading when the page went away is
  // dropped on return (its upload ended with the page).
  const [attaching, setAttaching] = useStoredState<Attaching[]>(`cn.attach.${project}.${id}`, [], (l) => !l.some((a) => a.path));
  const [section, setSection] = useStoredState<ViewData | null>(`cn.section.${project}.${id}`, null, (v) => !v);
  useEffect(() => { setAttaching((l) => l.filter((a) => a.path || a.error)); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const nextAttach = useRef(Date.now());
  const attachFiles = (files: File[]) => {
    for (const file of files) {
      const idn = nextAttach.current++;
      setAttaching((l) => [...l, { id: idn, name: file.name || 'pasted image', image: file.type.startsWith('image/') }]);
      api.attach(project, file).then(
        (a) => setAttaching((l) => l.map((x) => (x.id === idn ? { ...x, name: a.name, path: a.path, image: a.image } : x))),
        (e) => setAttaching((l) => l.map((x) => (x.id === idn ? { ...x, error: (e as Error).message } : x))),
      );
    }
  };
  const clearAttached = () => { setAttaching([]); setSection(null); };

  // During a run: a note it takes in now, or a question answered beside it.
  // Both come back on the run's own event stream (`user_note`, `aside`).
  // Anything attached goes as a note: a question is answered from the run's record.
  const talkToRun = async (message: string, attached = false) => {
    if (!last || sendingRef.current) return;
    sendingRef.current = true;
    setSending(true);
    setSendError('');
    try {
      if (talk === 'ask' && !attached) await api.runAsk(project, last.run, message);
      else await api.runNote(project, last.run, message);
      setDraft('');
      setContext(null);
      clearAttached();
      setTab('activity');
    } catch (err) {
      setSendError((err as Error).message);
    } finally {
      sendingRef.current = false;
      setSending(false);
    }
  };

  // Questions about a file asked from the Files tab: answered from the file,
  // without a run, and shown there; the page doesn't move.
  const [fileAnswers, setFileAnswers] = useState<FileAnswer[]>([]);
  const nextAnswer = useRef(1);
  const askFile = (path: string, line: number | null, question: string) => {
    const idn = nextAnswer.current++;
    setFileAnswers((l) => [{ id: idn, path, line, question }, ...l]);
    api.askFile(project, { path, line, question, session: id }).then(
      (r) => setFileAnswers((l) => l.map((a) => (a.id === idn ? { ...a, answer: r.answer } : a))),
      (e) => setFileAnswers((l) => l.map((a) => (a.id === idn ? { ...a, error: (e as Error).message } : a))),
    );
  };

  // Questions about what a page shows (failed steps, requests, findings):
  // answered from that data, on the page; during a run the helper may propose
  // a message for the agent.
  const [tabView, setTabView] = useState<ViewData | null>(null);
  // One thing the person chose to talk about (a code issue), until they let it go.
  const [pinnedView, setPinnedView] = useState<ViewData | null>(null);
  const [viewOff, setViewOff] = useState('');
  const pageViewRef = useRef<ViewData | null>(null);
  // One conversation per section, kept in this browser between visits.
  const chatKey = `cn.chats.${project}.${id}`;
  const [threads, setThreads] = useState<Record<string, ViewAnswer[]>>(() => {
    try { return JSON.parse(localStorage.getItem(chatKey) ?? '{}') as Record<string, ViewAnswer[]>; } catch { return {}; }
  });
  const [chatOpen, setChatOpen] = useState(false);
  const [chatShown, setChatShown] = useState<string | null>(null);
  useEffect(() => {
    try {
      // Only answered questions are kept; one still waiting is asked again if wanted.
      const kept = Object.fromEntries(Object.entries(threads).map(([k, l]) => [k, l.filter((a) => a.answer != null).slice(-30)]).filter(([, l]) => l.length));
      localStorage.setItem(chatKey, JSON.stringify(kept));
    } catch { /* storage off: the conversation lasts this visit */ }
  }, [threads, chatKey]);
  // Moving to another section shows its own conversation (a chip shows another).
  useEffect(() => { setChatShown(null); }, [tab, tabView?.label]);
  useEffect(() => { setPinnedView(null); }, [tab]);
  const updateTurn = (key: string, idn: number, change: Partial<ViewAnswer>) =>
    setThreads((all) => ({ ...all, [key]: (all[key] ?? []).map((a) => (a.id === idn ? { ...a, ...change } : a)) }));
  const askView = (view: ViewData, question: string, propose = true) => {
    const key = sectionKey(view.label);
    const idn = Date.now();
    const history = (threads[key] ?? []).filter((a) => a.answer).map((a) => ({ question: a.question, answer: a.answer as string }));
    setThreads((all) => ({ ...all, [key]: [...(all[key] ?? []), { id: idn, label: view.label, question }] }));
    setChatShown(key);
    setChatOpen(true);
    // The conversation opens beside the section, which keeps its height.
    setRailOpen(true);
    setSideTab('chat');
    const liveRun = running && last ? last.run : undefined;
    api.viewAsk(project, { label: view.label, data: view.data, question, session: id, run: liveRun, history, propose }).then(
      (r) => updateTurn(key, idn, { answer: r.answer, proposal: r.proposal }),
      (e) => updateTurn(key, idn, { error: (e as Error).message }),
    );
  };

  // Right-click "Ask about this": answered in the side chat from what was clicked;
  // a question of one's own or a message to the agent starts in the message box.
  const focusComposer = () => window.setTimeout(() => document.querySelector<HTMLTextAreaElement>('.run-compose textarea')?.focus(), 0);
  useAskHandler((target, kind, question) => {
    if (kind === 'custom') { setViewOff(''); setPinnedView(target); focusComposer(); return; }
    if (kind === 'agent') { setSection(target); setTalk('note'); focusComposer(); return; }
    askView(target, question, false);
  });

  // Talk about one code issue: the issue and the code around it go with each question.
  const discussIssue = async (f: Finding) => {
    const at = codeSpot(f.target);
    let code = '';
    if (at) {
      try {
        const body = await api.file(project, at.path);
        const lines = body.content.split('\n');
        const from = Math.max(0, (at.line ?? 1) - 26), to = Math.min(lines.length, (at.line ?? 1) + 25);
        code = `\n\nThe code (${at.path}, lines ${from + 1}-${to}):\n` + lines.slice(from, to).map((l, i) => `${String(from + i + 1).padStart(5)}  ${l}`).join('\n');
      } catch { /* the file may be gone: the issue alone is still worth asking about */ }
    }
    setViewOff('');
    setPinnedView({ label: `${t('review.title')} · ${f.title ?? t('session.untitled')}`, data: describeFinding(f) + code });
  };

  // A patch request for an issue, in the message box for the person to send.
  const patchIssue = (f: Finding) => {
    const at = codeSpot(f.target);
    setPinnedView(null);
    setDraft(t('review.patchDraft', { title: f.title ?? t('session.untitled'), where: at ? `${at.path}${at.line ? ':' + at.line : ''}` : (f.target ?? '') }));
  };

  const send = async () => {
    const text = draft.trim();
    if (!text) return;
    const ready = attaching.filter((a) => a.path).map((a) => a.path as string);
    const extra = (section ? `\n\nFrom the "${section.label}" section of the app:\n${section.data.slice(0, 8000)}` : '')
      + (ready.length ? `\n\nAttached files (in the project): ${ready.join(', ')}. Read them with FileRead; an image shows as a picture.` : '');
    // Attachments are for the agent, never the page's question helper.
    const attached = extra.length > 0;
    if (context && tab === 'code' && !attached) {
      askFile(context.path, context.line ?? null, text);
      setDraft('');
      return;
    }
    const view = pageViewRef.current;
    if (view && !context && !attached) {
      askView(view, text);
      setDraft('');
      return;
    }
    const message = (context ? `About ${context.path}${context.line ? ` (line ${context.line})` : ''}:\n${text}` : text) + extra;
    if (running) {
      await talkToRun(message, attached);
      return;
    }
    if (await post(message)) { setDraft(''); setContext(null); clearAttached(); }
  };

  const retest = useCallback((f: Finding) => {
    const sev = f.severity ? ` (${f.severity})` : '';
    setDraft(t('session.retestDraft', { title: f.title ?? t('session.untitled'), sev }));
  }, []);

  const pickContext = useCallback((c: RailContext) => { setContext(c); }, []);
  // Any file named anywhere in the session (a step, a finding, the agent's text)
  // opens in the code editor at its line.
  const openFile = useCallback((path: string, line: number | null) => {
    setCodeOpen({ path, line, nonce: Date.now() });
    setTab('code');
  }, []);

  /** Open the request a finding's evidence names, in the run that found it. */
  const openRequest = useCallback((f: Finding, n: number) => {
    if (f.run_found) setRunSel(f.run_found);
    setTrafficFocus({ n, nonce: Date.now() });
    setTab('traffic');
  }, []);

  const viewCalls = turns.reduce((t, turn) => t + (storeOf(turn.run)?.state.actions.filter((a) => a.detail?.kind === 'view').length ?? 0), 0);
  useEffect(() => {
    api.views(project).then(setSavedViews, () => setSavedViews([]));
  }, [project, viewCalls]);

  const viewActions = useMemo<ViewActions>(() => ({
    openRef: (ref: ViewRef) => {
      if (ref.file) { setCodeOpen({ path: ref.file, line: ref.line ?? null, nonce: Date.now() }); setTab('code'); }
      else if (ref.finding) setTab('findings');
      else if (ref.exchange && Number.isFinite(Number(ref.exchange))) { setTrafficFocus({ n: Number(ref.exchange), nonce: Date.now() }); setTab('traffic'); }
      else if (ref.url) window.open(ref.url, '_blank', 'noopener,noreferrer');
    },
    openView: (id: string) => { setViewSel(id); setTab('graph'); },
  }), []);

  // The side panel's Browser tab exists once the shown run has a page to show.
  // On a wide screen it comes forward once per run, unless a card waits or a
  // message is being written; on a narrow one nothing opens by itself.
  // (Hooks stay above the early returns.)
  const shownRun = runSel && turns.some((t) => t.run === runSel) ? runSel : last?.run ?? null;
  const shownActions = shownRun ? storeOf(shownRun)?.state.actions ?? [] : [];
  // The Browser pane is offered once the run used the browser at all; it only
  // comes forward by itself when there is a page to show.
  const browserUsed = shownActions.some((a) => a.name === 'Browser');
  const browserPage = hasBrowserPage(shownActions);
  const browserShownFor = useRef<string | null>(null);
  useEffect(() => {
    if (!browserPage || !shownRun || browserShownFor.current === shownRun) return;
    browserShownFor.current = shownRun;
    if (designWidth() >= 1100 && waitingOn === 0 && !draft) {
      setRailOpen(true);
      setSideTabState('browser');
    }
  }, [browserPage, shownRun, waitingOn, draft]);

  // What the shown run's browser called, for the Graph tab (fetched while it's open).
  const [graphTraffic, setGraphTraffic] = useState<TrafficRow[]>([]);
  useEffect(() => {
    setGraphTraffic([]);
    if (tab !== 'graph' || !shownRun) return;
    let live = true;
    const load = () => api.traffic(project, shownRun).then((r) => { if (live) setGraphTraffic(r.rows); }, () => {});
    load();
    const timer = running ? window.setInterval(load, 8000) : undefined;
    return () => { live = false; if (timer) window.clearInterval(timer); };
  }, [tab, project, shownRun, running]);


  if (missing) {
    return <div className="narrow"><div className="card empty"><strong>{t('session.notFound')}</strong>{t('session.notFoundHint')}</div></div>;
  }
  if (!session) {
    return (
      <div className="console">
        <header className="c-head"><span className="sk sk-title" /></header>
        <div className="act-col"><SkeletonThread label={t('session.openingSession')} /></div>
      </div>
    );
  }

  const mode = modes.find((m) => m.id === session.mode) ?? modes.find((m) => m.id === asShownMode(session.mode));
  const run = shownRun;
  const turn = turns.find((t) => t.run === run);
  const store = run ? storeOf(run) : undefined;
  const s = store?.state;
  const over = Boolean(s?.outcome);
  const lastStatus = lastStore?.state.outcome ?? last?.status ?? 'new';
  const edits = turns.flatMap((t) => storeOf(t.run)?.state.actions.filter((a) => a.detail?.kind === 'diff') ?? []);
  const finished = turns.filter((t) => storeOf(t.run)?.state.outcome).length;
  // Info items are facts, not issues: they get their own tab and no count as findings.
  const realFindings = findings.filter((f) => !isInfo(f));
  const provenFindings = realFindings.filter(isProven);
  const infoItems = findings.filter(isInfo);

  // What a question typed now would be about: what this tab shows.
  // Issues in the code (a finding that names a file): the Review tab.
  const codeIssues = realFindings.filter((f) => codeSpot(f.target));
  const computedView: ViewData | null =
    tab === 'review' && codeIssues.length ? { label: `${t('review.title')} (${codeIssues.length})`, data: joinItems(codeIssues.map(describeFinding), codeIssues.length) }
    : tab === 'findings' && realFindings.length ? { label: `${t('session.tabFindings')} (${realFindings.length})`, data: joinItems(realFindings.map(describeFinding), realFindings.length) }
    : tab === 'info' && infoItems.length ? { label: `${t('findings.infoTab')} (${infoItems.length})`, data: joinItems(infoItems.map(describeFinding), infoItems.length) }
    : tab === 'graph' && assets && assets.total > 0 ? { label: t('graph.title'), data: JSON.stringify(assets).slice(0, 40_000) }
    : null;
  const tabOwnView = pinnedView ?? (tab === 'activity' || tab === 'traffic' ? tabView : computedView);
  const pageView = tabOwnView && tabOwnView.label !== viewOff ? tabOwnView : null;
  pageViewRef.current = pageView;

  // Traffic is offered once any run in the session used the browser.
  // Traffic: the browser's, and (in a sandbox with the recording proxy) every program's.
  const anyBrowser = turns.some((t) => storeOf(t.run)?.state.actions.some((a) => a.name === 'Browser' || a.name === 'ShellExec'));
  // Every tool is there in every session, whatever its mode; each says what
  // it's waiting for when it's empty. Only Info review waits for an item.
  const visible = TABS.filter((t) => (t.key === 'info' ? infoItems.length > 0 : t.key === 'review' ? codeIssues.length > 0 : true) || t.key === tab);
  const active = TABS.find((t) => t.key === tab) ?? TABS[0];
  const shownView = viewSel && savedViews.some((v) => v.id === viewSel) ? viewSel : null;

  // The pane the side panel shows: Browser only exists once the run used it.
  const hasChat = Object.values(threads).some((l) => l.length > 0);
  const pane: SidePane = (sideTab === 'browser' && !browserUsed) || (sideTab === 'chat' && !hasChat) ? 'session' : sideTab;
  const panes: Array<{ id: SidePane; label: string; icon: IconName }> = [
    { id: 'session', label: t('session.paneSession'), icon: 'goal' },
    ...(browserUsed ? [{ id: 'browser' as const, label: t('session.paneBrowser'), icon: 'globe' as const }] : []),
    ...(hasChat ? [{ id: 'chat' as const, label: t('chat.title'), icon: 'chat' as const }] : []),
  ];

  /** A header switch: show the panel on `p`, or hide it if `p` is what it shows. */
  const togglePane = (p: SidePane) => {
    if (railOpen && pane === p) { setRailOpen(false); return; }
    setSideTab(p);
    setRailOpen(true);
  };
  const total = s ? Math.max(s.total, s.goals.length) : 0;
  const goalsDone = s?.goals.filter((g) => g.status === 'ok').length ?? 0;

  const stop = async () => {
    if (!last) return;
    setStopError('');
    lastStore?.setStopping(true);
    try { await api.cancel(last.run); } catch (e) { lastStore?.setStopping(false); setStopError((e as Error).message); }
  };

  return (
    <OpenFile.Provider value={openFile}>
    <ViewActionsContext.Provider value={viewActions}>
    <div className={`console mode-${session.mode || 'none'}${railOpen ? ' with-rail' : ''}`} style={{ ['--rail-w' as string]: `${rem(railW)}` }}>
      <header className="c-head">
        <div className="c-title">
          <Icon name={MODE_ICON[session.mode] ?? 'goal'} size={15} />
          <h1 title={`${liveTitle ?? session.title} · ${targetLabel(session.target)}`}>{liveTitle ?? session.title}</h1>
          <span className={'pill sm ' + STATUS[lastStatus].pill}><span className="dot" />{STATUS[lastStatus].label}</span>
          {turns.length > 1 && run !== last?.run && (
            <button type="button" className="chip link" onClick={() => setRunSel(null)} title={t('session.showLatestRun')}>
              {t('session.runOf', { n: turns.findIndex((x) => x.run === run) + 1, total: turns.length })}
            </button>
          )}
          {waitingOn > 0 && (
            <button type="button" className="pill sm warn waiting-pill" onClick={() => setTab('activity')}>
              <Icon name="shield" size={12} />{waitingOn > 1 ? t('session.waitingForYouN', { n: waitingOn }) : t('session.waitingForYou')}
            </button>
          )}
        </div>
        <div className="s-actions">
          <div className="pane-toggles" role="group" aria-label={t('session.sidePanel')}>
            {panes.map((p) => {
              const on = railOpen && pane === p.id;
              return (
                <button key={p.id} type="button" aria-pressed={on} onClick={() => togglePane(p.id)}
                        title={p.id === 'browser' ? (on ? t('session.hideBrowser') : t('session.showBrowser')) : (on ? t('session.hideSession') : t('session.showSession'))}>
                  <Icon name={p.icon} size={14} /><span className="pt-label">{p.label}</span>
                  {p.id === 'session' && total > 0 && <span className="count">{goalsDone}/{total}</span>}
                  {p.id === 'browser' && running && run === last?.run && <span className="dot run-dot" aria-label={t('session.live')} />}
                </button>
              );
            })}
          </div>
          <MoreMenu label={t('session.more')} sections={[
            { title: t('session.run'), items: turns.map((tn, i) => ({
                label: tn === last ? t('session.runLatest', { n: i + 1 }) : t('session.runN', { n: i + 1 }),
                checked: tn.run === run,
                onSelect: () => setRunSel(tn === last ? null : tn.run),
              })) },
            // The tabs already open findings and the report: only what they don't do is here.
            { items: [
                { label: t('session.approvalsMode', { mode: runModeLabel(session.run_mode) }), onSelect: () => { setRailOpen(true); setSideTab('session'); setPaneFocus({ card: 'engagement', at: Date.now() }); } },
              ] },
          ]} />
        </div>
      </header>

      <div className="c-body">
        <div className="c-work">
          <div ref={tabsRef} className={'tabs c-tabs' + tabEdges} role="tablist">
            {visible.map((t) => {
              const n = t.key === 'findings' ? provenFindings.filter((f) => !isDismissed(f)).length : t.key === 'info' ? infoItems.filter((f) => !isDismissed(f)).length : t.key === 'code' ? edits.length : t.key === 'graph' ? savedViews.length : t.key === 'review' ? codeIssues.length : 0;
              return (
                <button key={t.key} type="button" role="tab" className="tab" aria-selected={t.key === active.key}
                        onClick={(e) => { setTab(t.key); e.currentTarget.scrollIntoView({ block: 'nearest', inline: 'nearest' }); }}>
                  <Icon name={t.icon} size={14} />{t.name()}{n > 0 && <span className="count">{n}</span>}
                </button>
              );
            })}
          </div>
          <div className={'c-pane' + (active.key === 'code' || active.key === 'traffic' ? ' fill' : active.key === 'activity' ? ' flow' : '')} role="tabpanel">
            {active.key === 'activity' && (
              <RunBrowser.Provider value={running && last ? openLink : null}>
                {linkNote && <div className={'notice link-note' + (linkNote.bad ? '' : ' ok-note')} role="status">{linkNote.text}</div>}
                <Activity project={project} turns={turns} storeOf={storeOf} running={running} onAnswer={answer}
                          onShowPlan={() => { setRailOpen(true); setSideTab('session'); }}
                          onReport={(r) => { setRunSel(r === last?.run ? null : r); setTab('report'); }}
                          onResume={running ? undefined : resume} usageOf={(r) => usage.get(r)} onView={setTabView}
                          assets={assets} findings={findings} root={session ? targetLabel(session.target) : project} />
              </RunBrowser.Provider>
            )}
            {active.key === 'graph' && (
              // The project graph, and every diagram or table the agents drew, in one place.
              <div className="graph-tab">
                {(
                  <div className="filters graph-pick" role="group" aria-label={t('graph.title')}>
                    <button type="button" className="filter" aria-pressed={!shownView && viewSel !== FILE_TREE} onClick={() => setViewSel(null)}>
                      <Icon name="graph" size={12} />{t('graph.projectGraph')}
                    </button>
                    <button type="button" className="filter" aria-pressed={viewSel === FILE_TREE} onClick={() => setViewSel(FILE_TREE)}>
                      <Icon name="folder" size={12} />{t('tree.title')}
                    </button>
                    {savedViews.map((v) => (
                      <button key={v.id} type="button" className="filter" aria-pressed={shownView === v.id} onClick={() => setViewSel(v.id)}>
                        <Icon name={v.kind === 'table' ? 'table' : 'activity'} size={12} />{v.title || v.id}
                      </button>
                    ))}
                  </div>
                )}
                {viewSel === FILE_TREE ? <FileTreeGraph project={project} findings={realFindings} />
                  : shownView
                  ? <ViewsTab project={project} views={savedViews} findings={findings} selected={shownView} onSelect={setViewSel} reload={viewCalls} bare />
                  : <GraphView data={assets} findings={findings} traffic={anyBrowser ? graphTraffic : undefined} failed={turns.flatMap((x) => storeOf(x.run)?.state.actions.filter((a) => a.state === 'bad') ?? [])} root={session ? targetLabel(session.target) : project} live={running} />}
              </div>
            )}
            {active.key === 'code' && (
              <CodeTab project={project} findings={findings} edits={edits} changes={edits.length + finished}
                       context={context} onContext={pickContext} onRetest={retest} openAt={codeOpen}
                       onDiscuss={(f) => void discussIssue(f)} onPatch={patchIssue}
                       answers={fileAnswers} onDismissAnswer={(n) => setFileAnswers((l) => l.filter((a) => a.id !== n))}
                       onRunIt={(a) => { void post(`About ${a.path}${a.line ? ` (line ${a.line})` : ''}:\n${a.question}`); }} />
            )}
            {active.key === 'traffic' && (
              <TrafficTab project={project} run={run} running={running && run === last?.run} focus={trafficFocus} onView={setTabView} />
            )}
            {active.key === 'findings' && <Findings findings={realFindings} over={over} onRetest={retest} onOpenRequest={openRequest} project={project}
                                                    infoCount={infoItems.length} onShowInfo={() => setTab('info')} />}
            {active.key === 'review' && (
              <ReviewTab issues={codeIssues}
                         onOpen={(path, line) => { setCodeOpen({ path, line, nonce: Date.now() }); setTab('code'); }}
                         onDiscuss={(f) => void discussIssue(f)}
                         onPatch={patchIssue} />
            )}
            {active.key === 'info' && <InfoReview items={infoItems} project={project} onOpenRequest={openRequest} />}
            {active.key === 'report' && run && (
              <RunReport project={project} run={run} over={over} input={(narrative, brief) => ({
                brief,
                title: session.title, target: session.target, scope: session.scope,
                mode: [mode?.title, session.run_mode ? runModeLabel(session.run_mode) : ''].filter(Boolean).join(' · '),
                run, when: turn?.created ?? Math.floor(Date.now() / 1000), narrative,
                // This run's findings when they name it; else the project's.
                findings: realFindings.some((f) => f.run) ? realFindings.filter((f) => !f.run || f.run === run) : realFindings,
                info: infoItems,
                shots: (s?.actions ?? []).flatMap((a) => a.detail?.kind === 'image' && a.detail.data_url.startsWith('data:image/')
                  ? [{ caption: a.label || a.detail.alt || 'Screenshot', goal: a.goal, dataUrl: a.detail.data_url }] : []),
              })} />
            )}
          </div>
          <RunComposer draft={draft} onDraft={setDraft} context={context} onClearContext={() => setContext(null)} onSend={send}
                       about={context ? null : pageView?.label ?? null} onClearAbout={() => { if (pinnedView) setPinnedView(null); else setViewOff(pageView?.label ?? ''); }}
                       talk={talk} onTalk={setTalk} sending={sending} error={sendError || stopError}
                       running={running} stopping={Boolean(lastStore?.state.stopping)} onStop={stop}
                       attachments={attaching} onAttachFiles={attachFiles} onRemoveAttachment={(n) => setAttaching((l) => l.filter((a) => a.id !== n))}
                       onOpenAttachment={(path) => openFile(path, null)}
                       section={section?.label ?? null} onRemoveSection={() => setSection(null)}
                       onAttachSection={pageView ? () => { setSection(pageView); if (pinnedView) setPinnedView(null); else setViewOff(pageView.label); } : undefined}
                       runMode={(session.run_mode || 'autonomous') as RunModeId}
                       onRunMode={(m) => { api.updateSession(project, id, { run_mode: m }).then(setSession, (e) => setSendError((e as Error).message)); }}
                       model={model} onModel={setModel} />
        </div>

        {railOpen && <div className="rail-scrim" aria-hidden="true" onClick={() => setRailOpen(false)} />}
        {railOpen && (
          <aside className="rail" aria-label={t('session.sidePanel')}>
            <Grip edge="left" value={railW} onChange={setRailW} reset={340} label={t('session.resizeSidePanel')} />
            <div className="rail-head" role="tablist" aria-label={t('session.sidePanel')}>
              {panes.map((p) => (
                <button key={p.id} type="button" role="tab" className="rail-tab" aria-selected={pane === p.id}
                        onClick={() => setSideTab(p.id)}>
                  <Icon name={p.icon} size={14} />{p.label}
                </button>
              ))}
              <span className="spacer" />
              <button type="button" className="icon-btn" aria-label={t('session.hideSidePanel')} title={t('session.hide')} onClick={() => setRailOpen(false)}>
                <Icon name="chevron" size={15} />
              </button>
            </div>
            {pane === 'chat' ? (
              <SectionChat project={project} threads={threads} current={pageView ? sectionKey(pageView.label) : null}
                           shown={chatShown ?? (pageView ? sectionKey(pageView.label) : null)} open={chatOpen} onOpen={setChatOpen} onShow={setChatShown}
                           onClear={(k) => setThreads((all) => { const next = { ...all }; delete next[k]; return next; })}
                           onProposal={(k, n, p) => updateTurn(k, n, { proposal: p })} docked />
            ) : pane === 'session' ? (
              <SessionPane session={session} modeTitle={mode?.title ?? (session.mode ? pretty(session.mode) : '')}
                           state={s} running={running && run === last?.run} startedAt={turn?.created ?? null}
                           onRunMode={async (m) => { setSession(await api.updateSession(project, id, { run_mode: m })); }}
                           focus={paneFocus} />
            ) : (
              <BrowserPanel actions={s?.actions ?? []} project={project} run={run} running={running && run === last?.run} />
            )}
          </aside>
        )}
      </div>
    </div>
    </ViewActionsContext.Provider>
    </OpenFile.Provider>
  );
}
