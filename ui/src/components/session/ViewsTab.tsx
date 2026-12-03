import { useEffect, useState } from 'react';
import { api } from '../../api/client';
import type { Finding, ViewInfo, ViewSpec } from '../../api/types';
import { ago } from '../../lib/format';
import { t } from '../../lib/i18n';
import { useScrollEdges } from '../../lib/useScrollEdges';
import { Icon } from '../Icon';
import { DiagramView } from '../views/DiagramView';
import { TableView } from '../views/TableView';
import { SkeletonLines } from '../Skeleton';

const layoutLabel = (layout: string): string => {
  switch (layout) {
    case 'layered': return t('session.layoutFlow');
    case 'tree': return t('session.layoutTree');
    case 'radial': return t('session.layoutRadial');
    case 'grid': return t('session.layoutGrid');
    case 'bubble': return t('session.layoutBubbles');
    default: return t('session.layoutDiagram');
  }
};

/** Every view the agent drew in this project, merged across calls. */
export function ViewsTab({ project, views, findings, selected, onSelect, reload, bare = false }: {
  project: string;
  views: ViewInfo[];
  findings: Finding[];
  selected: string | null;
  onSelect: (id: string) => void;
  /** Bumped when a run draws again, to fetch the view afresh. */
  reload: number;
  /** Just the chosen view: the Graph tab lists them itself. */
  bare?: boolean;
}) {
  const [spec, setSpec] = useState<ViewSpec | null>(null);
  const [error, setError] = useState('');
  const [listRef, listEdges] = useScrollEdges<HTMLDivElement>();
  const current = selected && views.some((v) => v.id === selected) ? selected : views[0]?.id ?? null;

  useEffect(() => {
    if (!current) { setSpec(null); return; }
    let live = true;
    api.view(project, current).then(
      (v) => { if (live) { setSpec(v); setError(''); } },
      (e) => { if (live) { setSpec(null); setError((e as Error).message); } },
    );
    return () => { live = false; };
  }, [project, current, reload]);

  if (views.length === 0) {
    return (
      <div className="card empty">
        <strong>{t('session.noViews')}</strong>
        {t('session.noViewsHint')}
      </div>
    );
  }

  return (
    <div className={'views-tab' + (bare ? ' bare' : '')}>
      {!bare && <section className="card list-card views-list">
        <div className="card-head"><h2><Icon name="grid" size={15} />{t('session.views')}</h2><span className="spacer" /><span className="count">{views.length}</span></div>
        <div ref={listRef} className={'list' + listEdges}>
          {views.map((v) => (
            <button key={v.id} type="button" className="act" aria-selected={v.id === current ? 'true' : undefined} onClick={() => onSelect(v.id)}>
              <span className="ic"><Icon name={v.kind === 'table' ? 'doc' : 'activity'} size={13} /></span>
              <span style={{ minWidth: 0 }}>
                <span className="t">{v.title || v.id}</span>
                <span className="s">
                  {v.kind === 'table' ? t('session.tableRows', { n: v.items }) : t('session.layoutNodes', { layout: layoutLabel(v.layout ?? ''), n: v.items })} · {ago(v.updated)}
                </span>
              </span>
            </button>
          ))}
        </div>
      </section>}
      <section className="card views-main">
        {error && <div className="notice">{error}</div>}
        {!spec && !error && <div style={{ padding: '1rem' }}><SkeletonLines rows={6} label={t('session.openingView')} /></div>}
        {spec && (
          <>
            <div className="insp-head"><div className="top"><h2>{spec.title || spec.id}</h2></div></div>
            <div className="views-body">
              {spec.kind === 'diagram' ? <DiagramView spec={spec} findings={findings} /> : <TableView spec={spec} />}
            </div>
          </>
        )}
      </section>
    </div>
  );
}
