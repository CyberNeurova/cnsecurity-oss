import type { ModeId, ModeInfo, ProjectInfo, ProjectSession } from '../api/types';
import { ago, pretty, targetLabel } from '../lib/format';
import { t } from '../lib/i18n';
import { MODE_ICON, STATUS } from '../lib/modes';
import { go, lastProject, paths } from '../lib/routes';
import { asShownMode } from '../lib/modes';
import { SkeletonList } from './Skeleton';
import { useSessionMenu } from './SessionMenu';
import { Icon } from './Icon';

/** Every session of one mode, across all projects. */
export function ModePage({ mode, modes, all, loading = false, projects, onChanged = () => {} }: {
  mode: ModeId;
  modes: ModeInfo[];
  all: ProjectSession[];
  /** The list hasn't come yet: placeholders, not "no sessions". */
  loading?: boolean;
  projects: ProjectInfo[];
  onChanged?: () => void;
}) {
  const sessionMenu = useSessionMenu(onChanged);
  const info = modes.find((m) => m.id === mode);
  const title = info?.title ?? pretty(mode);
  const list = all.filter((s) => asShownMode(s.mode) === asShownMode(mode));
  const saved = lastProject.get();
  const home = saved && projects.some((p) => p.name === saved) ? saved : projects[0]?.name;

  return (
    <div className={`narrow wide mode-${mode}`}>
      <header className="proj-head">
        <span className="mode-ic big"><Icon name={MODE_ICON[mode]} size={20} /></span>
        <div style={{ flex: '1 1 200px', minWidth: 0 }}>
          <h1>{title}</h1>
          <p className="hint">{info?.summary ?? ''}</p>
        </div>
        <button type="button" className="btn small" onClick={() => go(home ? paths.project(home, mode) : paths.projects())}>
          <Icon name="plus" size={14} />{t('projects.newModeSession', { title: title.toLowerCase() })}
        </button>
      </header>

      <section className="card">
        <div className="card-head"><h2><Icon name="activity" size={15} />{t('projects.sessions')}</h2><span className="spacer" /><span className="count">{list.length}</span></div>
        {loading && list.length === 0 && <div className="card-body"><SkeletonList rows={5} label={t('projects.loading')} /></div>}
        {!loading && list.length === 0 && (
          <div className="empty"><strong>{t('projects.noModeSessions', { title: title.toLowerCase() })}</strong>{t('projects.startInAnyProject')}</div>
        )}
        {list.map((s) => (
          <div key={s.project + '/' + s.id} className="row-wrap s-wrap" onContextMenu={(e) => sessionMenu.open(e, s.project, s)}>
          <button type="button" className="s-row" onClick={() => go(paths.session(s.project, s.id))}>
            <span className="badge"><Icon name={MODE_ICON[mode]} size={13} /></span>
            <span className="s-main"><b>{s.title}</b><small><Icon name="folder" size={11} /> {s.project} · {targetLabel(s.target)}</small></span>
            <span className={'pill ' + STATUS[s.status].pill}><span className="dot" />{STATUS[s.status].label}</span>
            <small className="hint">{ago(s.updated)}</small>
          </button>
          <button type="button" className="row-more" aria-label={t('menu.more', { name: s.title })} aria-haspopup="menu"
                  onClick={(e) => sessionMenu.open(e, s.project, s)}><Icon name="menu" size={13} /></button>
          </div>
        ))}
        {sessionMenu.node}
      </section>
    </div>
  );
}
