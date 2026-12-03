import { memo } from 'react';
import { describeBrowserStep } from '../../lib/browserSteps';
import { CATEGORIES, shellTitle, toolName, type Category } from '../../lib/categories';
import { duration } from '../../lib/format';
import { t } from '../../lib/i18n';
import type { Action } from '../../state/mission';
import { Icon } from '../Icon';
import { Link } from '../Link';
import { CodeView, DataView, DiffView, Screenshot, SiteCard, Terminal } from '../viewers';
import { ChartView } from '../views/ChartView';
import { ViewPreview } from '../views/ViewPreview';

export interface ExplorerView {
  selected: number | null;
  follow: boolean;
  filter: Category | 'all';
  query: string;
}
export const freshView = (): ExplorerView => ({ selected: null, follow: true, filter: 'all', query: '' });

const LIST_MAX = 500;

export const titleOf = (a: Action) => {
  if (a.name === 'Browser') return describeBrowserStep(a);
  if (a.label) return a.label;
  if (a.target) return a.name === 'ShellExec' ? shellTitle(a.target) : a.target;
  return toolName(a.name);
};

export function ActionRow({ a, selected, onSelect }: { a: Action; selected?: boolean; onSelect: () => void }) {
  const sub = [toolName(a.name), a.label && a.target ? a.target : '', duration(a.elapsedMs)].filter(Boolean).join(' · ');
  return (
    <button type="button" className={'act ' + a.state} aria-selected={selected ? 'true' : undefined} onClick={onSelect}>
      <span className="ic"><Icon name={a.state === 'run' ? 'wait' : a.state === 'ok' ? 'ok' : 'bad'} size={13} spin={a.state === 'run'} /></span>
      <span style={{ minWidth: 0 }}><span className="t">{titleOf(a)}</span><span className="s">{sub}</span></span>
      <span className="cat" title={CATEGORIES[a.category].name}><Icon name={CATEGORIES[a.category].icon} size={14} /></span>
    </button>
  );
}

export function Explorer({ actions, view, onView, categories, emptyText }: {
  actions: Action[];
  view: ExplorerView;
  onView: (v: ExplorerView) => void;
  categories: Category[] | null;
  emptyText: string;
}) {
  const scoped = categories ? actions.filter((a) => categories.includes(a.category)) : actions;
  const present = categories ? [] : (Object.keys(CATEGORIES) as Category[]).filter((c) => scoped.some((a) => a.category === c));
  const q = view.query.trim().toLowerCase();
  const shown = scoped
    .filter((a) => view.filter === 'all' || a.category === view.filter)
    .filter((a) => !q || [a.name, a.label, a.target, toolName(a.name)].some((s) => s.toLowerCase().includes(q)))
    .reverse();
  const current = (view.follow ? shown[0] : shown.find((a) => a.id === view.selected)) ?? shown[0] ?? null;

  return (
    <div className="split">
      <section className="card list-card">
        <div className="list-tools">
          <input type="search" placeholder={t('session.searchActions')} value={view.query} aria-label={t('session.searchActions')}
                 onChange={(e) => onView({ ...view, query: e.target.value })} />
          {present.length > 1 && (
            <div className="filters">
              {(['all', ...present] as const).map((c) => (
                <button key={c} type="button" className="filter" aria-pressed={view.filter === c}
                        onClick={() => onView({ ...view, filter: c })}>
                  {c === 'all' ? t('session.allN', { n: scoped.length }) : CATEGORIES[c].name}
                </button>
              ))}
            </div>
          )}
          <label className="check" style={{ fontSize: "var(--fs-xs)" }}>
            <input type="checkbox" checked={view.follow} onChange={(e) => onView({ ...view, follow: e.target.checked })} />
            <span>{t('session.followNewest')}</span>
          </label>
        </div>
        <div className="list">
          {shown.length === 0 && <div className="empty">{q ? t('session.nothingMatches') : emptyText}</div>}
          {shown.slice(0, LIST_MAX).map((a) => (
            <ActionRow key={a.id} a={a} selected={current?.id === a.id}
                       onSelect={() => onView({ ...view, selected: a.id, follow: false })} />
          ))}
        </div>
      </section>
      <section className="card insp">
        {current ? <Inspector a={current} rev={current.rev} /> : <div className="empty"><strong>{t('session.nothingYet')}</strong>{emptyText}</div>}
      </section>
    </div>
  );
}

export const Inspector = memo(function Inspector({ a }: { a: Action; rev: number }) {
  return (
    <>
      <div className="insp-head">
        <div className="top">
          <span className="badge"><Icon name={CATEGORIES[a.category].icon} size={13} />{CATEGORIES[a.category].name}</span>
          <h2>{titleOf(a)}</h2>
          {a.added > 0 && <span className="chip add">+{a.added}</span>}
          {a.removed > 0 && <span className="chip del">−{a.removed}</span>}
          <span className={'pill ' + (a.state === 'run' ? 'run' : a.state === 'ok' ? 'ok' : 'bad')}>
            <span className="dot" />{a.state === 'run' ? t('session.stateRunning') : a.state === 'ok' ? t('session.stateDone') : t('session.stateFailed')}
          </span>
        </div>
        <div className="sub">{[toolName(a.name), a.target, duration(a.elapsedMs)].filter(Boolean).join('  ·  ')}</div>
        {a.goal && <div className="hint">{t('session.goalLabel', { goal: a.goal })}</div>}
      </div>
      <div className="insp-body"><ActionBody a={a} /></div>
    </>
  );
}, (prev, next) => prev.a.id === next.a.id && prev.rev === next.rev);

/** What one action did: its output, diff, page, image or error. */
export function ActionBody({ a }: { a: Action }) {
  const d = a.detail;
  return (
    <>
      {/^https?:\/\//.test(a.target ?? '') && d?.kind !== 'site' && <p className="path-label"><Link href={a.target!} /></p>}
      {a.state === 'run' && !d && <Terminal command={a.target} live={a.tail.length ? a.tail : [t('session.running')]} />}
      {d?.kind === 'diff' && <><p className="path-label">{d.path}</p><DiffView before={d.old} after={d.new} path={d.path} /></>}
      {d?.kind === 'file' && <><p className="path-label">{d.path}</p><CodeView text={d.content} path={d.path} /></>}
      {d?.kind === 'output' && <Terminal command={d.command} exit={d.exit_code} stdout={d.stdout} stderr={d.stderr} />}
      {d?.kind === 'site' && <SiteCard link={d.url} title={d.title} />}
      {d?.kind === 'image' && <Screenshot src={d.data_url} alt={d.alt} />}
      {d?.kind === 'listing' && <><p className="path-label">{d.target}</p><CodeView text={d.content} lang="plain" /></>}
      {d?.kind === 'error' && <div className="notice">{d.message}</div>}
      {d?.kind === 'data' && <DataView content={d.content} lang={a.category === 'binary' ? 'c' : undefined} />}
      {d?.kind === 'chart' && <ChartView spec={d.spec} />}
      {d?.kind === 'view' && <ViewPreview spec={d.spec} />}
      {a.state !== 'run' && !d && <p className="hint">{t('session.stepNothing')}</p>}
      {d && a.tail.length > 0 && d.kind !== 'output' && (
        <details><summary className="hint">{t('session.liveOutput')}</summary><Terminal live={a.tail} /></details>
      )}
    </>
  );
}
