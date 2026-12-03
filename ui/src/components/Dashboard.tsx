import { useEffect, useMemo, useState } from 'react';
import { api } from '../api/client';
import type { Finding, ProjectInfo, ProjectSession } from '../api/types';
import { ago, gradeOf, isOpenFinding, SEVERITIES, severityOf, targetLabel } from '../lib/format';
import { t } from '../lib/i18n';
import { STATUS } from '../lib/modes';
import { go, paths } from '../lib/routes';
import { Icon } from './Icon';
import { SevMark } from './SevMark';
import { SkeletonLines } from './Skeleton';

const SHOWN = ['critical', 'high', 'medium', 'low'] as const;

/** The workspace at a glance: what waits for you, what runs, what was found. */
export function Dashboard({ all, projects, loading }: { all: ProjectSession[]; projects: ProjectInfo[]; loading: boolean }) {
  const [findings, setFindings] = useState<Finding[] | null>(null);
  useEffect(() => {
    const load = () => api.allFindings().then(setFindings, () => setFindings((f) => f ?? []));
    load();
    const timer = window.setInterval(load, 30_000);
    return () => window.clearInterval(timer);
  }, []);

  const waiting = all.filter((s) => (s.waiting ?? 0) > 0);
  const running = all.filter((s) => s.status === 'running' && !(s.waiting ?? 0));
  const recent = [...all].sort((a, b) => b.updated - a.updated).slice(0, 8);
  const open = useMemo(() => (findings ?? []).filter(isOpenFinding), [findings]);
  const bySeverity = (sev: string) => open.filter((f) => severityOf(f.severity) === sev).length;
  const byProject = useMemo(() => projects.map((p) => {
    const mine = (findings ?? []).filter((f) => f.project === p.name);
    return { p, grade: gradeOf(mine), open: mine.filter(isOpenFinding) };
  }).sort((a, b) => a.grade.localeCompare(b.grade) * -1 || b.open.length - a.open.length), [projects, findings]);

  return (
    <div className="page">
      <header className="page-head">
        <div>
          <h1>{t('dash.title')}</h1>
          <p className="page-lede">{t('dash.lede')}</p>
        </div>
      </header>

      <section className="dash-tiles" aria-label={t('dash.findings')}>
        {SHOWN.map((sev) => (
          <button key={sev} type="button" className={'dash-tile ' + sev} onClick={() => go(paths.findings())}>
            <span className="dash-tile-top"><SevMark severity={sev} />{t(`findings.sev.${sev}` as Parameters<typeof t>[0])}</span>
            <strong>{findings ? bySeverity(sev) : '–'}</strong>
          </button>
        ))}
      </section>

      <div className="dash-grid">
        <section className="panel">
          <h2 className="panel-title">{t('dash.waiting')}<span className="panel-n">{waiting.length}</span></h2>
          {loading ? <SkeletonLines rows={2} label={t('projects.loading')} />
            : waiting.length === 0 ? <p className="panel-empty">{t('dash.waitingNone')}</p>
            : <ul className="rows">{waiting.map((s) => <SessionRow key={s.project + s.id} s={s} note={t('dash.cards', { n: s.waiting ?? 0 })} warn />)}</ul>}
        </section>
        <section className="panel">
          <h2 className="panel-title">{t('dash.running')}<span className="panel-n">{running.length}</span></h2>
          {loading ? <SkeletonLines rows={2} label={t('projects.loading')} />
            : running.length === 0 ? <p className="panel-empty">{t('dash.runningNone')}</p>
            : <ul className="rows">{running.map((s) => <SessionRow key={s.project + s.id} s={s} note={s.busy?.doing ?? STATUS.running.label} />)}</ul>}
        </section>
      </div>

      <div className="dash-grid">
        <section className="panel">
          <h2 className="panel-title">{t('nav.projects')}<span className="panel-n">{projects.length}</span></h2>
          {projects.length === 0 ? <p className="panel-empty">{t('nav.noProjects')}</p> : (
            <ul className="rows">
              {byProject.map(({ p, grade, open: o }) => (
                <li key={p.name}>
                  <button type="button" className="row" onClick={() => go(paths.project(p.name))}>
                    <span className={'grade g-' + grade} title={t('dash.gradeRule')}>{grade}</span>
                    <span className="row-text">
                      <span className="row-title">{p.name}</span>
                      <small>{t(p.sessions === 1 ? 'dash.projectLineOne' : 'dash.projectLine', { sessions: p.sessions, open: o.length })}</small>
                    </span>
                    <span className="row-marks">
                      {SEVERITIES.filter((s) => s !== 'info').map((s) => {
                        const n = o.filter((f) => severityOf(f.severity) === s).length;
                        return n ? <span key={s} className={'mini-count ' + s}><SevMark severity={s} size={11} />{n}</span> : null;
                      })}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>
        <section className="panel">
          <h2 className="panel-title">{t('dash.recent')}</h2>
          {loading ? <SkeletonLines rows={4} label={t('projects.loading')} />
            : recent.length === 0 ? <p className="panel-empty">{t('dash.recentNone')}</p>
            : <ul className="rows">{recent.map((s) => <SessionRow key={s.project + s.id} s={s} note={ago(s.updated)} />)}</ul>}
        </section>
      </div>
    </div>
  );
}

function SessionRow({ s, note, warn }: { s: ProjectSession; note: string; warn?: boolean }) {
  return (
    <li>
      <button type="button" className="row" onClick={() => go(paths.session(s.project, s.id))}>
        <span className={'state-dot ' + (warn ? 'warn' : s.status)} aria-hidden="true" />
        <span className="row-text">
          <span className="row-title">{s.title}</span>
          <small>{s.project} · {targetLabel(s.target)}</small>
        </span>
        <span className={'row-note' + (warn ? ' warn' : '')}>{note}</span>
        <Icon name="arrow" size={12} />
      </button>
    </li>
  );
}
