import { useEffect, useState } from 'react';
import { api } from '../api/client';
import type { BriefInfo, Finding, ProjectAssets, ModeId, ModeInfo, Profile, SessionSummary, StartSessionRequest } from '../api/types';
import { SEVERITIES, ago, gradeOf, isInfo, isOpenFinding, isProven, severityOf, targetLabel } from '../lib/format';
import { t } from '../lib/i18n';
import { MODE_ICON, STATUS } from '../lib/modes';
import { go, paths, PROJECT_TABS, type ProjectTab, goNewSession } from '../lib/routes';
import { AssetsCard } from './AssetsCard';
import { RelatedCard } from './RelatedCard';
import { ReconBoard } from './ReconBoard';
import { Composer } from './Composer';
import { Icon, type IconName } from './Icon';
import { lastImport } from './ImportCode';
import { BriefCard } from './BriefCard';
import { targetKind } from './NewProject';
import { SkeletonLines, SkeletonList } from './Skeleton';
import { useSessionMenu } from './SessionMenu';
import { SevMark } from './SevMark';
import { Findings } from './mission/Findings';
import { FileTreeGraph } from './session/FileTreeGraph';
import { ChainExplorer } from './ChainExplorer';
import { ProjectAsk } from './ProjectAsk';
import { Locked } from '../lib/plan';

const TAB_LABEL: Record<ProjectTab, { label: () => string; icon: IconName }> = {
  overview: { label: () => t('proj.tabOverview'), icon: 'grid' },
  sessions: { label: () => t('projects.sessions'), icon: 'activity' },
  findings: { label: () => t('nav.findings'), icon: 'flag' },
  chains: { label: () => t('chain.tab'), icon: 'graph' },
  code: { label: () => t('files.tab'), icon: 'code' },
  assets: { label: () => t('recon.title'), icon: 'target' },
  reports: { label: () => t('proj.tabReports'), icon: 'doc' },
};

/** What a project is, from its brief: a codebase, a website or host, or a program. */
function kindOf(brief: BriefInfo | null): string {
  if (brief?.brief.program) return t('proj.kindProgram', { name: brief.brief.program.name });
  // A codebase is a folder: "." (the project's own files) or a path.
  if (/^(\.(\/|$)|\/|[A-Za-z]:\\)/.test(brief?.target?.trim() ?? '')) return t('proj.kindCode');
  return brief?.brief.targets.some((x) => targetKind(x) !== 'note') ? t('proj.kindSite') : t('proj.kindNone');
}

export function ProjectHome({ project, sessions, modes, profiles, mode, tab, onStarted }: {
  project: string;
  /** `null` while they load. */
  sessions: SessionSummary[] | null;
  modes: ModeInfo[];
  profiles: Profile[];
  mode?: ModeId;
  tab: ProjectTab;
  onStarted: () => void;
}) {
  // `null` while loading: the page shows placeholders shaped like what's coming.
  const [findingsOrNull, setFindings] = useState<Finding[] | null>(null);
  const findings = findingsOrNull ?? [];
  const [assets, setAssets] = useState<ProjectAssets | null>(null);
  useEffect(() => { setAssets(null); api.assets(project).then(setAssets, () => {}); }, [project]);
  const [defaults, setDefaults] = useState({ target: '', scope: '' });
  const sessionMenu = useSessionMenu(onStarted);
  const loadingSessions = sessions === null;
  const sessionList = sessions ?? [];
  const latest = sessionList[0]?.id;
  // Freshly imported code: point the first session at it, with the code focus.
  const [imported] = useState(() => lastImport.name === project);
  const codeProfile = imported ? profiles.find((p) => p.domains.includes('codebase'))?.name : undefined;

  useEffect(() => {
    setFindings(null);
    api.findings(project).then(setFindings, () => setFindings([]));
  }, [project]);

  // The project's brief: what may be tested, what not, and how.
  const [brief, setBrief] = useState<BriefInfo | null>(null);
  useEffect(() => { setBrief(null); api.brief(project).then(setBrief, () => setBrief({ brief: { targets: [], out_of_scope: [], instructions: '' }, target: null, scope: '' })); }, [project]);

  // A new session starts from the brief; without one, from where the last session pointed.
  useEffect(() => {
    if (!brief) return;
    if (brief.target && brief.scope) {
      setDefaults({ target: brief.target, scope: brief.scope });
      return;
    }
    setDefaults({ target: imported ? '.' : '', scope: '' });
    if (!latest) return;
    api.session(project, latest).then((s) => setDefaults({ target: s.target, scope: s.scope }), () => {});
  }, [project, latest, imported, brief]);

  const start = async (req: StartSessionRequest) => {
    const started = await api.startSession(project, req);
    onStarted();
    go(paths.session(project, started.session.id));
  };

  // Info items are reviewed apart and never counted as findings.
  // So are findings whose proof doesn't check out.
  const notInfo = findings.filter((f) => !isInfo(f));
  const real = notInfo.filter(isProven);
  const unprovenN = notInfo.length - real.length;
  const infoN = findings.length - notInfo.length;
  const open = findings.filter(isOpenFinding);
  const grade = gradeOf(findings);
  const running = sessionList.filter((s) => s.status === 'running');
  const waiting = sessionList.reduce((n, s) => n + (s.waiting ?? 0), 0);
  const loaded = !loadingSessions && findingsOrNull !== null;
  const [asking, setAsking] = useState(false);

  const sessionRows = (list: SessionSummary[]) => (
    <ul className="rows">
      {list.map((s) => (
        <li key={s.id} className="row-wrap" onContextMenu={(e) => sessionMenu.open(e, project, s)}>
          <button type="button" className="row" onClick={() => go(paths.session(project, s.id))}>
            <span className="badge"><Icon name={MODE_ICON[s.mode] ?? 'goal'} size={13} /></span>
            <span className="row-text">
              <span className="row-title">{s.title}</span>
              <small>{targetLabel(s.target)} · {t(s.turns === 1 ? 'projects.runsOne' : 'projects.runsOther', { n: s.turns })}</small>
            </span>
            {s.waiting ? <span className="row-note warn">{t('dash.cards', { n: s.waiting })}</span> : null}
            <span className={'pill ' + STATUS[s.status].pill}><span className="dot" />{STATUS[s.status].label}</span>
            <span className="row-note">{ago(s.updated)}</span>
          </button>
          <button type="button" className="row-more" aria-label={t('menu.more', { name: s.title })} aria-haspopup="menu"
                  onClick={(e) => sessionMenu.open(e, project, s)}><Icon name="menu" size={13} /></button>
        </li>
      ))}
    </ul>
  );

  return (
    <div className={'page' + (tab === 'chains' || tab === 'findings' ? ' fit' : '')}>
      <header className="page-head proj-page-head">
        <div className="proj-title">
          <span className="proj-kind">{kindOf(brief)}</span>
          <h1>{project}</h1>
          {loaded ? (
            <p className="page-lede">
              {t(sessionList.length === 1 ? 'projects.sessionsOne' : 'projects.sessionsOther', { n: sessionList.length })}
              {' · '}{t(open.length === 1 ? 'proj.openOne' : 'proj.openOther', { n: open.length })}
            </p>
          ) : <p className="page-lede"><span className="sk sk-inline" /></p>}
          <div className="proj-state">
            {loaded && <span className={'grade g-' + grade} title={t('dash.gradeRule')}>{grade}</span>}
            {running.length > 0 && <span className="pill run"><span className="dot" />{t('proj.running', { n: running.length })}</span>}
            {waiting > 0 && <span className="pill warn"><span className="dot" />{t('dash.cards', { n: waiting })}</span>}
          </div>
        </div>
        <div className="page-actions">
          <button type="button" className={'btn outline small' + (asking ? ' on' : '')} aria-expanded={asking} onClick={() => setAsking((v) => !v)}>
            <Icon name="chat" size={13} />{t('ask.title')}
          </button>
          <a className="icon-btn" href={paths.graph(project)} title={t('graph.open')} aria-label={t('graph.open')}><Icon name="graph" size={15} /></a>
          <button type="button" className="btn small" onClick={() => goNewSession(project)}><Icon name="plus" size={13} />{t('menu.newSession')}</button>
        </div>
      </header>

      <nav className="page-tabs" aria-label={project}>
        {PROJECT_TABS.map((k) => (
          <a key={k} href={paths.projectTab(project, k)} aria-current={tab === k ? 'page' : undefined}>
            {TAB_LABEL[k].label()}
            {k === 'sessions' && sessionList.length > 0 && <span className="tab-n">{sessionList.length}</span>}
            {k === 'findings' && real.length > 0 && <span className="tab-n">{real.length}</span>}
          </a>
        ))}
      </nav>

      {asking && <ProjectAsk project={project} findings={findings} sessions={sessionList} onClose={() => setAsking(false)} />}

      {tab === 'chains' && <ChainExplorer project={project} />}

      {tab === 'overview' && <>
        {imported && !loadingSessions && sessionList.length === 0 && (
          <p className="notice ok-note"><Icon name="ok" size={14} />{t('projects.codeImported')}</p>
        )}
        {brief ? <BriefCard project={project} info={brief} onSaved={setBrief} />
          : <section className="card sk-card" role="status" aria-label={t('projects.loading')}><span className="sk sk-icon" /><SkeletonLines rows={2} /></section>}
        {!loadingSessions && sessionList.length === 0 && brief?.target && <h2 className="sec-title">{t('projects.brief.startFirst')}</h2>}
        <Locked note={false}><Composer modes={modes} profiles={profiles} defaults={defaults}
                                      briefTargets={brief?.target ? brief.brief.targets.filter((x) => targetKind(x) !== 'note') : undefined} initialMode={mode} initialProfile={codeProfile} onStart={start} draftKey={project} /></Locked>
        <p className="hint">{t('projects.authorizedOnly')}</p>

        <div className="dash-grid">
          <section className="panel">
            <h2 className="panel-title">{t('dash.recent')}
              {sessionList.length > 5 && <a className="panel-link" href={paths.projectTab(project, 'sessions')}>{t('proj.allSessions', { n: sessionList.length })}</a>}
            </h2>
            {loadingSessions ? <div className="panel-pad"><SkeletonList rows={3} label={t('projects.loading')} /></div>
              : sessionList.length === 0 ? <p className="panel-empty">{t('projects.noSessionsYet')}</p>
              : sessionRows(sessionList.slice(0, 5))}
          </section>
          <section className="panel">
            <h2 className="panel-title">{t('projects.findingsInProject')}
              {real.length > 0 && <a className="panel-link" href={paths.projectTab(project, 'findings')}>{t('proj.seeAll')}</a>}
            </h2>
            {findingsOrNull === null ? <div className="panel-pad"><SkeletonLines rows={4} label={t('projects.loading')} /></div> : (
              <div className="panel-pad sev-list">
                {SEVERITIES.filter((s) => s !== 'info').map((s) => {
                  const n = open.filter((f) => severityOf(f.severity) === s).length;
                  return (
                    <div key={s} className="sev-line">
                      <SevMark severity={s} /><span>{t(`findings.sev.${s}` as Parameters<typeof t>[0])}</span><b>{n}</b>
                    </div>
                  );
                })}
                {unprovenN > 0 && <p className="hint info-note"><Icon name="flag" size={13} />{t('findings.unprovenKept', { n: unprovenN })}</p>}
                {infoN > 0 && <p className="hint info-note"><Icon name="info" size={13} />{t('findings.infoKept', { n: infoN })}</p>}
              </div>
            )}
          </section>
        </div>
      </>}

      {tab === 'sessions' && (
        <section className="panel">
          <h2 className="panel-title">{t('projects.sessions')}<span className="panel-n">{sessionList.length}</span></h2>
          {loadingSessions ? <div className="panel-pad"><SkeletonList rows={4} label={t('projects.loading')} /></div>
            : sessionList.length === 0 ? <p className="panel-empty">{t('projects.noSessionsYet')}</p>
            : sessionRows(sessionList)}
        </section>
      )}

      {tab === 'findings' && (findingsOrNull === null
        ? <SkeletonLines rows={6} label={t('projects.loading')} />
        : <div className="fit-body fit-scroll"><Findings findings={real} over project={project} infoCount={infoN} /></div>)}

      {tab === 'code' && <FileTreeGraph project={project} findings={findings} />}

      {tab === 'assets' && <>
        {assets && assets.total > 0 ? (
          <section className="panel">
            <h2 className="panel-title">{t('recon.title')}
              <a className="panel-link" href={paths.graph(project)}>{t('graph.open')}</a></h2>
            <div className="panel-pad"><ReconBoard data={assets} findings={findings} root={brief?.target ? targetLabel(brief.target) : project} /></div>
          </section>
        ) : <p className="panel-empty">{t('proj.noAssets')}</p>}
        <AssetsCard project={project} />
        <RelatedCard project={project} onAdded={() => { api.brief(project).then(setBrief, () => {}); }} />
      </>}

      {tab === 'reports' && (
        <section className="panel">
          <h2 className="panel-title">{t('proj.tabReports')}</h2>
          {(() => {
            const done = sessionList.filter((s) => s.status !== 'running' && s.status !== 'new' && s.run);
            if (loadingSessions) return <div className="panel-pad"><SkeletonList rows={3} label={t('projects.loading')} /></div>;
            if (done.length === 0) return <p className="panel-empty">{t('proj.noReports')}</p>;
            return (
              <ul className="rows">
                {done.map((s) => (
                  <li key={s.id}>
                    <button type="button" className="row" onClick={() => go(paths.session(project, s.id, 'report'))}>
                      <Icon name="doc" size={14} />
                      <span className="row-text">
                        <span className="row-title">{s.title}</span>
                        <small>{targetLabel(s.target)} · {STATUS[s.status].label}</small>
                      </span>
                      <span className="row-note">{ago(s.updated)}</span>
                      <Icon name="arrow" size={12} />
                    </button>
                  </li>
                ))}
              </ul>
            );
          })()}
        </section>
      )}
      {sessionMenu.node}
    </div>
  );
}
