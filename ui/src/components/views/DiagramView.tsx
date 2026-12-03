import { useEffect, useMemo, useRef, useState, type PointerEvent as RPointerEvent, type ReactNode } from 'react';
import { uiScale } from '../../lib/scale';
import { Menu } from '../Menu';
import type { DiagramNode, DiagramSpec, Finding } from '../../api/types';
import { severityOf } from '../../lib/format';
import { locale, t } from '../../lib/i18n';
import { clusterSpec, isCluster } from '../../lib/cluster';
import { exitPoint, layoutOf, type Placed } from '../../lib/layout';
import { useScrollEdges } from '../../lib/useScrollEdges';
import { Icon } from '../Icon';
import { canOpen, hueOf, refLabel, statusTone, useOpenRef } from './context';

const clipText = (s: string, n: number) => (s.length > n ? s.slice(0, n - 1) + '…' : s);

function download(name: string, type: string, body: string) {
  const url = URL.createObjectURL(new Blob([body], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function edgePath(a: Placed, b: Placed, route: 'horizontal' | 'vertical' | 'straight'): string {
  if (route === 'horizontal' && b.x > a.x) {
    const x1 = a.x + a.w / 2, x2 = b.x - b.w / 2, mid = (x1 + x2) / 2;
    return `M${x1},${a.y} C${mid},${a.y} ${mid},${b.y} ${x2},${b.y}`;
  }
  if (route === 'vertical' && b.y > a.y) {
    const y1 = a.y + a.h / 2, y2 = b.y - b.h / 2, mid = (y1 + y2) / 2;
    return `M${a.x},${y1} C${a.x},${mid} ${b.x},${mid} ${b.x},${y2}`;
  }
  const [x1, y1] = exitPoint(a, b.x, b.y);
  const [x2, y2] = exitPoint(b, a.x, a.y);
  return `M${x1},${y1} L${x2},${y2}`;
}

type Box = { x: number; y: number; w: number; h: number };

export function DiagramView({ spec: full, findings = [], compact = false, toolsStart, toolsEnd }: {
  spec: DiagramSpec;
  findings?: Finding[];
  compact?: boolean;
  /** A host's own controls, in the same row (one toolbar, not two). */
  toolsStart?: ReactNode;
  toolsEnd?: ReactNode;
}) {
  const [more, setMore] = useState<{ x: number; y: number } | null>(null);
  // Big fan-outs fold into groups that open on a click.
  const [opened, setOpened] = useState<Set<string>>(new Set());
  const spec = useMemo(() => clusterSpec(full, opened), [full, opened]);
  const layout = useMemo(() => layoutOf(spec), [spec]);
  const openRef = useOpenRef();
  const [selected, setSelected] = useState<string | null>(null);
  // The lens: a node's whole name and summary while the pointer is on it.
  const [lens, setLens] = useState<{ id: string; x: number; y: number } | null>(null);
  const [query, setQuery] = useState('');
  // The part of the drawing on screen, in drawing units; null fits it all. It is
  // absolute so a live refresh that grows the drawing doesn't move the person's view.
  const [view, setView] = useState<Box | null>(null);
  const svg = useRef<SVGSVGElement>(null);
  const drag = useRef<{ x: number; y: number; box: Box; moved: boolean } | null>(null);
  const [scrollRef, scrollEdges] = useScrollEdges<HTMLDivElement>();
  // Nodes the person dragged, as offsets from where the layout put them.
  const [offsets, setOffsets] = useState<Record<string, { x: number; y: number }>>({});
  const nodeDrag = useRef<{ id: string; x: number; y: number; ox: number; oy: number; moved: boolean } | null>(null);

  useEffect(() => { setView(null); setSelected(null); setOffsets({}); setOpened(new Set()); }, [full.id, full.layout]);

  const placed = useMemo(() => {
    const m = new Map<string, Placed>();
    for (const [id, p] of layout.nodes) {
      const o = offsets[id];
      m.set(id, o ? { ...p, x: p.x + o.x, y: p.y + o.y } : p);
    }
    return m;
  }, [layout, offsets]);
  const moved = Object.keys(offsets).length > 0;

  const b = layout.bounds;
  const { x: vx, y: vy, w: vw, h: vh } = view ?? b;
  const bounds = useRef(b);
  bounds.current = b;
  // Zoom about the middle of what is on screen, 0.2× to 6× the whole drawing.
  const zoomBy = (f: number) => setView((v) => {
    const all = bounds.current;
    const c = v ?? all;
    const w = all.w / Math.min(6, Math.max(0.2, (all.w / c.w) * f));
    const h = c.h * (w / c.w);
    return { x: c.x + (c.w - w) / 2, y: c.y + (c.h - h) / 2, w, h };
  });

  // Wheel zoom needs a non-passive listener to keep the page from scrolling.
  useEffect(() => {
    const el = svg.current;
    if (!el) return;
    // Plain scrolling moves the page; a pinch (sent as ctrl+wheel) or ⌘/Ctrl+scroll zooms.
    const onWheel = (e: WheelEvent) => {
      if (!e.ctrlKey && !e.metaKey) return;
      e.preventDefault();
      zoomBy(e.deltaY < 0 ? 1.12 : 1 / 1.12);
    };
    el.addEventListener('wheel', onWheel, { passive: false });
    return () => el.removeEventListener('wheel', onWheel);
  }, []);

  const onDown = (e: RPointerEvent<SVGSVGElement>) => {
    if (e.button !== 0) return;
    drag.current = { x: e.clientX, y: e.clientY, box: { x: vx, y: vy, w: vw, h: vh }, moved: false };
  };
  const onNodeDown = (id: string, e: RPointerEvent<SVGGElement>) => {
    e.stopPropagation();
    if (e.button !== 0) return;
    const o = offsets[id] ?? { x: 0, y: 0 };
    nodeDrag.current = { id, x: e.clientX, y: e.clientY, ox: o.x, oy: o.y, moved: false };
    svg.current?.setPointerCapture(e.pointerId);
  };
  const onMove = (e: RPointerEvent<SVGSVGElement>) => {
    if (!svg.current) return;
    const scale = vw / svg.current.clientWidth;
    const n = nodeDrag.current;
    if (n) {
      const dx = e.clientX - n.x, dy = e.clientY - n.y;
      if (Math.abs(dx) + Math.abs(dy) > 3) n.moved = true;
      if (n.moved) setOffsets((o) => ({ ...o, [n.id]: { x: n.ox + dx * scale, y: n.oy + dy * scale } }));
      return;
    }
    const d = drag.current;
    if (!d) return;
    const dx = e.clientX - d.x, dy = e.clientY - d.y;
    if (Math.abs(dx) + Math.abs(dy) > 3) d.moved = true;
    if (d.moved) setView({ ...d.box, x: d.box.x - dx * scale, y: d.box.y - dy * scale });
  };
  // A press on a node that didn't move is its click (the canvas holds the
  // pointer while a node may be dragged, so the node's own click never fires).
  const onUp = () => {
    const n = nodeDrag.current;
    if (n && !n.moved) pick(n.id);
    setTimeout(() => { drag.current = null; nodeDrag.current = null; }, 0);
  };
  const wasDragged = () => Boolean(drag.current?.moved || nodeDrag.current?.moved);

  const byId = useMemo(() => new Map(spec.nodes.map((n) => [n.id, n])), [spec.nodes]);
  // A group opens or folds; anything else is picked, and the view closes in
  // on it and what it links to (the rest fades).
  const pick = (id: string) => {
    if (!isCluster(id)) {
      setSelected(id);
      const near = [id, ...spec.edges.flatMap((e) => (e.from === id ? [e.to] : e.to === id ? [e.from] : []))];
      const ps = near.map((n) => placed.get(n)).filter((p): p is Placed => Boolean(p));
      if (ps.length) {
        const x0 = Math.min(...ps.map((p) => p.x - p.w / 2)), x1 = Math.max(...ps.map((p) => p.x + p.w / 2));
        const y0 = Math.min(...ps.map((p) => p.y - p.h / 2)), y1 = Math.max(...ps.map((p) => p.y + p.h / 2));
        const pad = 60;
        const k = Math.max(1, Math.min(2.5, b.w / (x1 - x0 + pad * 2), b.h / (y1 - y0 + pad * 2)));
        const w = b.w / k, h = b.h / k;
        setView({ x: (x0 + x1) / 2 - w / 2, y: (y0 + y1) / 2 - h / 2, w, h });
      }
      return;
    }
    setSelected(null);
    setOpened((o) => { const next = new Set(o); if (next.has(id)) next.delete(id); else next.add(id); return next; });
  };
  // What a right-click on a node asks about: the node and what it links to.
  const askText = useMemo(() => {
    const near = new Map<string, string[]>();
    for (const e of spec.edges) {
      const a = byId.get(e.from)?.label, c = byId.get(e.to)?.label;
      if (a && c) {
        (near.get(e.from) ?? near.set(e.from, []).get(e.from)!).push(`→ ${c}${e.label ? ` (${e.label})` : ''}`);
        (near.get(e.to) ?? near.set(e.to, []).get(e.to)!).push(`← ${a}${e.label ? ` (${e.label})` : ''}`);
      }
    }
    return (n: DiagramNode) => [
      `${n.label}${n.kind ? ` — ${n.kind}` : ''}${n.status ? ` [${n.status}]` : ''}`,
      n.group ? `group: ${spec.groups.find((g) => g.id === n.group)?.label ?? n.group}` : '',
      n.ref ? `points to: ${refLabel(n.ref)}` : '',
      n.note ?? '',
      ...(near.get(n.id) ?? []).slice(0, 40),
    ].filter(Boolean).join('\n');
  }, [spec.edges, spec.groups, byId]);
  const severity = useMemo(() => new Map(findings.filter((f) => f.id).map((f) => [f.id!, severityOf(f.severity)])), [findings]);
  const q = query.trim().toLowerCase();
  const hit = (n: DiagramNode) => !q || [n.label, n.id, n.kind, n.group, n.note].some((s) => s?.toLowerCase().includes(q));
  const linked = useMemo(() => {
    if (!selected) return null;
    const s = new Set([selected]);
    for (const e of spec.edges) {
      if (e.from === selected) s.add(e.to);
      if (e.to === selected) s.add(e.from);
    }
    return s;
  }, [selected, spec.edges]);
  const dim = (id: string) => (linked ? !linked.has(id) : q ? !hit(byId.get(id)!) : false);
  const sel = selected ? byId.get(selected) : undefined;
  const groupLabel = new Map(spec.groups.map((g) => [g.id, g.label]));
  const usedGroups = [...new Set(spec.nodes.map((n) => n.group).filter((g): g is string => Boolean(g)))];
  const bubble = spec.layout === 'bubble';
  const maxValue = Math.max(1e-9, ...spec.edges.map((e) => e.value ?? 0));
  const markerId = `arrow-${spec.id}`;

  const exportSvg = () => {
    if (!svg.current) return;
    const clone = svg.current.cloneNode(true) as SVGSVGElement;
    clone.setAttribute('viewBox', `${b.x} ${b.y} ${b.w} ${b.h}`);
    clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
    download(`${spec.id}.svg`, 'image/svg+xml', new XMLSerializer().serializeToString(clone));
  };

  return (
    <div className={'diagram' + (compact ? ' compact' : '')}>
      <div className="diagram-tools">
        {toolsStart}
        {!compact && (
          <input type="search" className="diagram-find" placeholder={t('session2.findInView')} value={query} aria-label={t('session2.findInView')}
                 onChange={(e) => { setQuery(e.target.value); setSelected(null); }} />
        )}
        <span className="hint diagram-count" title={t('session2.diagramHint')}>{t('session2.nodesLinks', { nodes: spec.nodes.length, links: spec.edges.length })}</span>
        <span className="spacer" />
        <span className="diagram-zoom" role="group" aria-label={t('session2.zoomIn')}>
          <button type="button" className="icon-btn sm" aria-label={t('session2.zoomOut')} title={t('session2.zoomOut')} onClick={() => zoomBy(1 / 1.25)}><span className="minus" /></button>
          <button type="button" className="icon-btn sm" aria-label={t('session2.fitToView')} title={t('session2.fitShort')} onClick={() => setView(null)}><Icon name="grid" size={14} /></button>
          <button type="button" className="icon-btn sm" aria-label={t('session2.zoomIn')} title={t('session2.zoomIn')} onClick={() => zoomBy(1.25)}><Icon name="plus" size={14} /></button>
        </span>
        {toolsEnd}
        {!compact ? (
          <button type="button" className="icon-btn sm" aria-label={t('session2.moreActions')} title={t('session2.moreActions')} aria-haspopup="menu"
                  onClick={(e) => { const r = e.currentTarget.getBoundingClientRect(); setMore({ x: r.right - 200, y: r.bottom + 4 }); }}>
            <Icon name="menu" size={14} />
          </button>
        ) : moved && <button type="button" className="btn outline small" onClick={() => setOffsets({})}>{t('session2.resetLayout')}</button>}
      </div>
      {more && (
        <Menu x={more.x} y={more.y} label={t('session2.moreActions')} onClose={() => setMore(null)} items={[
          ...(moved ? [{ label: t('session2.resetLayout'), icon: 'refresh' as const, onSelect: () => setOffsets({}) }] : []),
          { label: t('session2.downloadSvg'), icon: 'download' as const, onSelect: exportSvg },
          { label: t('session2.downloadJson'), icon: 'download' as const, onSelect: () => download(`${spec.id}.json`, 'application/json', JSON.stringify(full, null, 2)) },
        ]} />
      )}

      <div className={'diagram-body' + (!compact && sel ? ' with-side' : '')}>
        <div ref={scrollRef} className={'diagram-scroll' + scrollEdges}>
        <svg ref={svg} className="diagram-svg" viewBox={`${vx} ${vy} ${vw} ${vh}`} role="img"
             style={{ aspectRatio: `${Math.round(b.w)} / ${Math.round(b.h)}`, minWidth: compact ? undefined : Math.round(b.w * 0.75) }}
             aria-label={spec.title ?? t('session2.diagram')} preserveAspectRatio="xMidYMid meet"
             onPointerDown={onDown} onPointerMove={onMove} onPointerUp={onUp} onPointerLeave={onUp}
             onClick={() => { if (!wasDragged() && !nodeDrag.current) setSelected(null); }}>
          <defs>
            <marker id={markerId} viewBox="0 0 10 10" refX="9" refY="5" markerUnits="userSpaceOnUse" markerWidth="9" markerHeight="9" orient="auto-start-reverse">
              <path d="M0,0 L10,5 L0,10 z" className="d-arrow" />
            </marker>
          </defs>
          {layout.frames.map((f) => (
            <g key={'f' + f.id} className="d-frame" style={{ ['--h' as string]: hueOf(f.id) }}>
              {f.r != null
                ? <circle cx={f.x} cy={f.y} r={f.r} />
                : <rect x={f.x - f.w / 2} y={f.y - f.h / 2} width={f.w} height={f.h} rx={10} />}
              <text x={f.x} y={f.r != null ? f.y - f.r + 14 : f.y - f.h / 2 + 17} textAnchor={f.r != null ? 'middle' : 'start'}
                    dx={f.r != null ? 0 : -f.w / 2 + 12}>{clipText(f.label, f.r != null ? Math.max(6, Math.floor(f.r / 4)) : 40)}</text>
            </g>
          ))}
          {spec.edges.map((e, i) => {
            const a = placed.get(e.from), c = placed.get(e.to);
            if (!a || !c) return null;
            const faded = linked ? !(linked.has(e.from) && linked.has(e.to) && (e.from === selected || e.to === selected)) : q ? dim(e.from) && dim(e.to) : false;
            const width = e.value != null ? 1.4 + 5 * Math.sqrt(e.value / maxValue) : undefined;
            return (
              <g key={i} className={'d-edge' + (faded ? ' faded' : '') + (e.style === 'dashed' ? ' dashed' : '') + (e.style === 'flow' ? ' flow' : '')}>
                <path d={edgePath(a, c, layout.route)} markerEnd={bubble ? undefined : `url(#${markerId})`}
                      style={width ? { strokeWidth: width } : undefined} />
                {e.value != null && <title>{`${e.label ? e.label + ': ' : ''}${e.value.toLocaleString(locale())}`}</title>}
                {e.label && !bubble && !compact && (
                  <text x={(a.x + c.x) / 2} y={(a.y + c.y) / 2 - 4} textAnchor="middle">{clipText(e.label, 24)}</text>
                )}
              </g>
            );
          })}
          {spec.nodes.map((n) => {
            const p = placed.get(n.id);
            if (!p) return null;
            const tone = statusTone(n.status);
            const sev = n.ref?.finding ? severity.get(n.ref.finding) : undefined;
            const cls = 'd-node' + (isCluster(n.id) ? ' cluster' : '') + (n.group ? ' grouped' : '') + (tone ? ' tone-' + tone : '') + (selected === n.id ? ' sel' : '') + (dim(n.id) ? ' faded' : '');
            const style = n.group ? { ['--h' as string]: hueOf(n.group) } : undefined;
            return (
              <g key={n.id} className={cls} style={style} tabIndex={0} role="button" aria-label={n.label}
                 data-ask={isCluster(n.id) ? undefined : `${spec.title ?? t('session2.diagram')} · ${n.label}`} data-ask-data={isCluster(n.id) ? undefined : askText(n)}
                 onPointerDown={(ev) => onNodeDown(n.id, ev)}
                 onPointerEnter={(ev) => setLens({ id: n.id, x: ev.clientX, y: ev.clientY })}
                 onPointerLeave={() => setLens((l) => (l?.id === n.id ? null : l))}
                 onClick={(ev) => ev.stopPropagation()}
                 onKeyDown={(ev) => { if (ev.key === 'Enter') pick(n.id); }}>
                {p.r != null ? (
                  <>
                    <circle cx={p.x} cy={p.y} r={p.r} />
                    {p.r >= 22 && <text x={p.x} y={p.y + 4} textAnchor="middle">{clipText(n.label, Math.floor(p.r / 3.6))}</text>}
                  </>
                ) : (
                  <>
                    <rect x={p.x - p.w / 2} y={p.y - p.h / 2} width={p.w} height={p.h} rx={8} />
                    <text x={p.x - p.w / 2 + 10} y={n.kind ? p.y - 2 : p.y + 4}>{clipText(n.label, 21)}</text>
                    {n.kind && <text className="d-kind" x={p.x - p.w / 2 + 10} y={p.y + 13}>{clipText(n.kind, 24)}</text>}
                  </>
                )}
                {sev && <circle className={'d-sev sev-' + sev} cx={p.x + p.w / 2 - 6} cy={p.y - p.h / 2 + 6} r={5} />}
                {canOpen(n.ref) && p.r == null && <circle className="d-link" cx={p.x + p.w / 2 - 8} cy={p.y + p.h / 2 - 8} r={2.5} />}
              </g>
            );
          })}
        </svg>
        {lens && byId.get(lens.id) && !nodeDrag.current && (() => {
          const n = byId.get(lens.id)!;
          const left = Math.min(lens.x + 14, window.innerWidth - 340 * uiScale());
          const top = Math.min(lens.y + 14, window.innerHeight - 220 * uiScale());
          return (
            <div className="d-lens" style={{ left, top }} role="tooltip">
              <strong>{n.label}</strong>
              {n.kind && <span className="d-lens-kind">{n.kind}</span>}
              {n.note && <p>{n.note.length > 420 ? n.note.slice(0, 420) + '…' : n.note}</p>}
              {!isCluster(n.id) && <span className="hint">{t('diagram.lensClick')}</span>}
            </div>
          );
        })()}
        </div>

        {!compact && sel && (
          <aside className="diagram-side">
            {sel ? (
              <>
                <div className="d-side-head">
                  <b>{sel.label}</b>
                  <button type="button" className="icon-btn sm" aria-label={t('session2.clearSelection')} onClick={() => setSelected(null)}><Icon name="bad" size={13} /></button>
                </div>
                <dl className="kv">
                  {sel.kind && <><dt>{t('session2.kind')}</dt><dd>{sel.kind}</dd></>}
                  {sel.group && <><dt>{t('session2.group')}</dt><dd>{groupLabel.get(sel.group) ?? sel.group}</dd></>}
                  {sel.status && <><dt>{t('session2.rowStatus')}</dt><dd className={'tone-t ' + statusTone(sel.status)}>{sel.status}</dd></>}
                  {sel.size != null && <><dt>{t('session2.colSize')}</dt><dd>{sel.size}</dd></>}
                  {sel.ref && <><dt>{t('session2.pointsTo')}</dt><dd>{refLabel(sel.ref)}</dd></>}
                </dl>
                {sel.note && <p className="d-note">{sel.note}</p>}
                {sel.ref && canOpen(sel.ref) && openRef && (
                  <button type="button" className="btn small" onClick={() => openRef(sel.ref!)}><Icon name="arrow" size={14} />{t('session2.open')}</button>
                )}
                {sel.ref?.exchange && !canOpen(sel.ref) && <p className="hint">{t('session2.exchangeNotBuilt')}</p>}
                <p className="sec-label" style={{ marginTop: '0.75rem' }}>{t('session2.connections')}</p>
                <ul className="d-links">
                  {spec.edges.filter((e) => e.from === sel.id || e.to === sel.id).map((e, i) => {
                    const other = byId.get(e.from === sel.id ? e.to : e.from);
                    if (!other) return null;
                    return (
                      <li key={i}>
                        <button type="button" className="link-btn" onClick={() => setSelected(other.id)}>
                          {e.from === sel.id ? '→' : '←'} {other.label}
                        </button>
                        {e.label && <span className="hint"> · {e.label}</span>}
                      </li>
                    );
                  })}
                  {!spec.edges.some((e) => e.from === sel.id || e.to === sel.id) && <li className="hint">{t('session2.noneShort')}</li>}
                </ul>
              </>
            ) : (
              <>
                <p className="hint">{t('session2.diagramHint')}</p>
                {usedGroups.length > 0 && (
                  <>
                    <p className="sec-label" style={{ marginTop: '0.75rem' }}>{t('session2.groups')}</p>
                    <ul className="d-legend">
                      {usedGroups.map((g) => (
                        <li key={g} style={{ ['--h' as string]: hueOf(g) }}><i />{groupLabel.get(g) ?? g}</li>
                      ))}
                    </ul>
                  </>
                )}
              </>
            )}
          </aside>
        )}
      </div>
      {!compact && !sel && usedGroups.length > 0 && (
        <ul className="d-legend inline">
          {usedGroups.map((g) => <li key={g} style={{ ['--h' as string]: hueOf(g) }}><i />{groupLabel.get(g) ?? g}</li>)}
        </ul>
      )}
    </div>
  );
}
