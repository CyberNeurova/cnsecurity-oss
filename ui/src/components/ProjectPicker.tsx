import type { ProjectInfo } from '../api/types';
import { ago } from '../lib/format';
import { t } from '../lib/i18n';
import { go, paths } from '../lib/routes';
import { Icon } from './Icon';
import { NewProject } from './NewProject';
import { Locked } from '../lib/plan';

/** Every project, and the way to start a new one. With none yet, the
 * new-project steps are the page. */
export function ProjectPicker({ projects, onCreated }: { projects: ProjectInfo[]; onCreated: (name: string) => void }) {
  if (projects.length === 0) {
    return <Locked note={false}><NewProject first onCreated={onCreated} /></Locked>;
  }
  return (
    <div className="narrow wide">
      <header className="proj-head">
        <span className="mode-ic big"><Icon name="folder" size={20} /></span>
        <div>
          <h1>{t('projects.eyebrow')}</h1>
          <p className="hint">{t('projects.listLede')}</p>
        </div>
        <span className="spacer" />
        <Locked note={false}>
          <button type="button" className="btn" onClick={() => go(paths.newProject())}><Icon name="plus" size={15} />{t('projects.np.title')}</button>
        </Locked>
      </header>
      <div className="proj-grid">
        {projects.map((p) => (
          <button key={p.name} type="button" className="proj-card" onClick={() => go(paths.project(p.name))}>
            <span className="mode-ic"><Icon name={p.program ? 'flag' : 'folder'} size={18} /></span>
            <b>{p.name}</b>
            {p.program && <small className="proj-prog">{p.program}</small>}
            <small>
              {p.targets ? t(p.targets === 1 ? 'projects.targetsOne' : 'projects.targetsOther', { n: p.targets }) + ' · ' : ''}
              {p.sessions ? t(p.sessions === 1 ? 'projects.sessionsOne' : 'projects.sessionsOther', { n: p.sessions }) : t('projects.noSessions')} · {ago(p.updated)}
            </small>
          </button>
        ))}
      </div>
    </div>
  );
}
