import { useEffect, useMemo, useState } from 'react';
import { api } from '../api/client';
import type { DiagramLayout, Finding, ProjectAssets, TrafficRow, ViewRef } from '../api/types';
import { SEVERITIES, isInfo, targetLabel } from '../lib/format';
import { go, paths } from '../lib/routes';
import { SkeletonLines } from './Skeleton';
import { ViewActionsContext, type ViewActions } from './views/context';
import { buildFailuresGraph, buildFindingsGraph, buildGraph, hostsOf, type GraphMode, type Layer } from '../lib/graph';
import type { Action } from '../state/mission';
import { t } from '../lib/i18n';
import { Icon } from './Icon';
import { Picker, type PickerOption } from './Picker';
import { DiagramView } from './views/DiagramView';

const LAYERS: Array<{ key: Layer; label: () => string }> = [
  { key: 'services', label: () => t('graph.layer.services') },
  { key: 'pages', label: () => t('graph.layer.pages') },
  { key: 'tech', label: () => t('graph.layer.tech') },
  { key: 'findings', label: () => t('graph.layer.findings') },
  { key: 'traffic', label: () => t('graph.layer.traffic') },
];

const KEY = 'cn.graph';
function saved(): { layers?: Layer[]; layout?: DiagramLayout; mode?: GraphMode } {
  try { return JSON.parse(localStorage.getItem(KEY) ?? '{}'); } catch { return {}; }
}

/** The project graph: everything recorded and how it connects, with layer,
 * host and severity filters and a full-screen mode. `traffic` adds what a
 * session's browser called. */
export function GraphView({ data, findings, traffic, failed, root, live }: {
  data: ProjectAssets | null;
  findings: Finding[];
  traffic?: TrafficRow[];
  /** The session's failed steps, for the "Failed steps" view. */
  failed?: Action[];
  root: string;
  live?: boolean;
}) {
  const [mode, setMode] = useState<GraphMode>(() => saved().mode ?? 'surface');
  const [layers, setLayers] = useState<Set<Layer>>(() => new Set(saved().layers ?? ['services', 'pages', 'findings', 'traffic']));
  const [layout, setLayout] = useState<DiagramLayout>(() => saved().layout ?? 'layered');
  const [host, setHost] = useState('');
  // Info items are notes, not findings: shown only when asked for.
  const [floor, setFloor] = useState('low');
  const [full, setFull] = useState(false);
  const [showOpen, setShowOpen] = useState(false);
  useEffect(() => { try { localStorage.setItem(KEY, JSON.stringify({ layers: [...layers], layout, mode })); } catch { /* private mode */ } }, [layers, layout, mode]);
  useEffect(() => {
    if (!full) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setFull(false); };
    window.addEventListener('keydown', onKey);
    document.body.classList.add('graph-open');
    return () => { window.removeEventListener('keydown', onKey); document.body.classList.remove('graph-open'); };
  }, [full]);

  const assets = useMemo(() => data?.assets ?? [], [data]);
  const hosts = useMemo(() => hostsOf(assets, findings), [assets, findings]);
  const shownMode: GraphMode = mode === 'failures' && !failed ? 'surface' : mode;
  const spec = useMemo(
    () => shownMode === 'findings' ? buildFindingsGraph(findings, { root, host: host || null, minSeverity: floor, layout })
      : shownMode === 'failures' ? buildFailuresGraph(failed ?? [], { root, layout })
      : buildGraph(assets, findings, traffic ?? [], { root, layers, host: host || null, minSeverity: floor, layout }),
    [shownMode, assets, findings, traffic, failed, root, layers, host, floor, layout],
  );
  const modes: PickerOption<GraphMode>[] = [
    { value: 'surface', label: t('graph.view.surface') },
    { value: 'findings', label: t('graph.view.findings') },
    ...(failed ? [{ value: 'failures' as const, label: t('graph.view.failures') }] : []),
  ];

  const hostOptions: PickerOption<string>[] = useMemo(
    () => [{ value: '', label: t('graph.allHosts') }, ...hosts.map((h) => ({ value: h, label: h }))],
    [hosts],
  );
  const floors: PickerOption<string>[] = SEVERITIES.map((s) => ({ value: s, label: s === 'info' ? t('graph.sevAll') : t('graph.sevFrom', { severity: t(`findings.sev.${s}` as Parameters<typeof t>[0]) }) }));
  const layouts: PickerOption<DiagramLayout>[] = [
    { value: 'layered', label: t('session.layoutFlow') },
    { value: 'tree', label: t('session.layoutTree') },
    { value: 'radial', label: t('session.layoutRadial') },
  ];
  const toggle = (l: Layer) => setLayers((cur) => {
    const next = new Set(cur);
    if (next.has(l)) next.delete(l); else next.add(l);
    return next;
  });

  if (!data) return <SkeletonLines rows={6} label={t('graph.title')} />;
  const nothing = shownMode === 'findings' ? spec.nodes.length <= 1
    : shownMode === 'failures' ? !(failed?.length)
    : assets.length === 0 && !findings.some((f) => floor === 'info' || !isInfo(f)) && !(traffic?.length);
  if (nothing && shownMode !== 'surface') {
    return (
      <div className="graph">
        <div className="diagram-tools"><Picker name={t('graph.viewName')} value={shownMode} options={modes} onChange={setMode} /></div>
        <div className="rb-empty">
          <Icon name={shownMode === 'failures' ? 'ok' : 'flag'} size={18} />
          <b>{shownMode === 'failures' ? t('graph.noFailures') : t('graph.noIssues')}</b>
        </div>
      </div>
    );
  }
  if (nothing) {
    return (
      <div className="rb-empty">
        <Icon name="graph" size={18} />
        <b>{live ? t('recon.waiting') : t('graph.emptyTitle')}</b>
        <span className="hint">{t('graph.emptyHint')}</span>
      </div>
    );
  }

  const shownLayers = LAYERS.filter((l) => l.key !== 'traffic' || traffic);
  return (
    <div className={'graph' + (full ? ' full' : '')} role={full ? 'dialog' : undefined} aria-modal={full || undefined} aria-label={full ? t('graph.title') : undefined}>
      <DiagramView spec={spec} findings={findings}
        toolsStart={<>
          <Picker name={t('graph.viewName')} value={shownMode} options={modes} onChange={setMode} />
          {shownMode === 'surface' && <span className="graph-show">
            <button type="button" className="picker-btn" aria-haspopup="true" aria-expanded={showOpen} onClick={() => setShowOpen((v) => !v)}>
              <span className="k">{t('graph.layers')}</span>
              <span className="v">{shownLayers.every((l) => layers.has(l.key)) ? t('graph.everything') : t('graph.nOfM', { n: shownLayers.filter((l) => layers.has(l.key)).length, m: shownLayers.length })}</span>
              <Icon name="down" size={13} />
            </button>
            {showOpen && (
              <div className="graph-show-menu" role="group" aria-label={t('graph.layers')} onMouseLeave={() => setShowOpen(false)}>
                {shownLayers.map((l) => (
                  <label key={l.key} className="check"><input type="checkbox" checked={layers.has(l.key)} onChange={() => toggle(l.key)} /><span>{l.label()}</span></label>
                ))}
              </div>
            )}
          </span>}
          {shownMode !== 'failures' && <Picker name={t('graph.hostName')} value={host} options={hostOptions} onChange={setHost} />}
          {shownMode !== 'failures' && <Picker name={t('graph.layer.findings')} value={floor} options={floors} onChange={setFloor} />}
          <Picker name={t('graph.layoutName')} value={layout} options={layouts} onChange={setLayout} />
        </>}
        toolsEnd={<>
          {live && <span className="pill sm run"><span className="dot" />{t('recon.live')}</span>}
          <button type="button" className="icon-btn sm" onClick={() => setFull((v) => !v)} aria-label={full ? t('graph.exitFull') : t('graph.fullScreen')} title={full ? t('graph.exitFull') : t('graph.fullScreen')}>
            <Icon name={full ? 'close' : 'expand'} size={14} />
          </button>
        </>} />
    </div>
  );
}

/** A project's graph on its own page (`#/p/<project>/graph`), refreshed while it's open. */
export function ProjectGraph({ project }: { project: string }) {
  const [assets, setAssets] = useState<ProjectAssets | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [root, setRoot] = useState(project);
  useEffect(() => {
    let live = true;
    const load = () => {
      api.assets(project).then((a) => { if (live) setAssets(a); }, () => { if (live) setAssets((cur) => cur ?? { summary: { hosts: 0, services: 0, urls: 0, checks_done: 0, checks_expected: 0, leads: 0 }, assets: [], total: 0 }); });
      api.findings(project).then((f) => { if (live) setFindings(f); }, () => {});
    };
    load();
    api.brief(project).then((b) => { if (live && b.target) setRoot(targetLabel(b.target)); }, () => {});
    const timer = window.setInterval(() => { if (document.visibilityState === 'visible') load(); }, 15000);
    return () => { live = false; window.clearInterval(timer); };
  }, [project]);
  const actions = useMemo<ViewActions>(() => ({
    openRef: (ref: ViewRef) => {
      if (ref.url) window.open(ref.url, '_blank', 'noopener,noreferrer');
      else if (ref.finding) go(paths.findings());
    },
    openView: () => {},
  }), []);
  return (
    <div className="narrow wide graph-page">
      <a className="link-btn graph-back" href={paths.project(project)}><Icon name="back" size={14} />{t('graph.back')}</a>
      <header className="proj-head">
        <span className="mode-ic big"><Icon name="graph" size={20} /></span>
        <div>
          <h1>{t('graph.title')} · {project}</h1>
          <p className="hint">{t('graph.lede')}</p>
        </div>
      </header>
      <ViewActionsContext.Provider value={actions}>
        <GraphView data={assets} findings={findings} root={root} />
      </ViewActionsContext.Provider>
    </div>
  );
}
