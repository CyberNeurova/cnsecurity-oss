import type { DiagramEdge, DiagramSpec } from '../api/types';

/** A placed node; `x`, `y` are its centre. Circles (bubble layout) set `r`. */
export interface Placed { x: number; y: number; w: number; h: number; r?: number }
/** A drawn container: a group's box (grid) or circle (bubble). */
export interface Frame { id: string; label: string; x: number; y: number; w: number; h: number; r?: number; depth: number }
export interface Layout {
  nodes: Map<string, Placed>;
  frames: Frame[];
  bounds: { x: number; y: number; w: number; h: number };
  /** How edges are drawn. */
  route: 'horizontal' | 'vertical' | 'straight';
}

export const NODE_W = 156;
export const NODE_H = 44;
const GAP_X = 72;
const GAP_Y = 22;
/** A layer longer than this wraps into more columns. */
const WRAP = 14;
const COL_GAP = 24;

function validEdges(spec: DiagramSpec): DiagramEdge[] {
  const ids = new Set(spec.nodes.map((n) => n.id));
  return spec.edges.filter((e) => e.from !== e.to && ids.has(e.from) && ids.has(e.to));
}

function boundsOf(nodes: Map<string, Placed>, frames: Frame[]) {
  let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
  const take = (x: number, y: number, w: number, h: number) => {
    x0 = Math.min(x0, x - w / 2); y0 = Math.min(y0, y - h / 2); x1 = Math.max(x1, x + w / 2); y1 = Math.max(y1, y + h / 2);
  };
  for (const p of nodes.values()) take(p.x, p.y, p.w, p.h);
  for (const f of frames) take(f.x, f.y, f.w, f.h);
  if (!Number.isFinite(x0)) return { x: 0, y: 0, w: 100, h: 100 };
  const pad = 24;
  return { x: x0 - pad, y: y0 - pad, w: x1 - x0 + pad * 2, h: y1 - y0 + pad * 2 };
}

/** Edges with cycles broken (back edges reversed), so a layering exists. */
function acyclic(ids: string[], edges: DiagramEdge[]): Array<[string, string]> {
  const out = new Map<string, string[]>();
  for (const id of ids) out.set(id, []);
  for (const e of edges) out.get(e.from)!.push(e.to);
  const state = new Map<string, 1 | 2>();
  const back = new Set<string>();
  const visit = (u: string) => {
    state.set(u, 1);
    for (const v of out.get(u)!) {
      if (state.get(v) === 1) back.add(u + '\u0000' + v);
      else if (!state.has(v)) visit(v);
    }
    state.set(u, 2);
  };
  for (const id of ids) if (!state.has(id)) visit(id);
  return edges.map((e) => (back.has(e.from + '\u0000' + e.to) ? [e.to, e.from] : [e.from, e.to]));
}

/** Longest-path layers over a DAG. */
function layersOf(ids: string[], dag: Array<[string, string]>): Map<string, number> {
  const indeg = new Map(ids.map((id) => [id, 0]));
  const succ = new Map<string, string[]>(ids.map((id) => [id, []]));
  for (const [a, b] of dag) { indeg.set(b, indeg.get(b)! + 1); succ.get(a)!.push(b); }
  const layer = new Map(ids.map((id) => [id, 0]));
  const queue = ids.filter((id) => indeg.get(id) === 0);
  while (queue.length) {
    const u = queue.shift()!;
    for (const v of succ.get(u)!) {
      layer.set(v, Math.max(layer.get(v)!, layer.get(u)! + 1));
      indeg.set(v, indeg.get(v)! - 1);
      if (indeg.get(v) === 0) queue.push(v);
    }
  }
  return layer;
}

function layered(spec: DiagramSpec): Layout {
  const ids = spec.nodes.map((n) => n.id);
  const group = new Map(spec.nodes.map((n) => [n.id, n.group ?? '']));
  const dag = acyclic(ids, validEdges(spec));
  const layer = layersOf(ids, dag);
  const count = Math.max(0, ...layer.values()) + 1;
  const rows: string[][] = Array.from({ length: count }, () => []);
  for (const id of ids) rows[layer.get(id)!].push(id);
  for (const r of rows) r.sort((a, b) => group.get(a)!.localeCompare(group.get(b)!));

  const preds = new Map<string, string[]>(ids.map((id) => [id, []]));
  const succs = new Map<string, string[]>(ids.map((id) => [id, []]));
  for (const [a, b] of dag) { succs.get(a)!.push(b); preds.get(b)!.push(a); }
  const pos = new Map<string, number>();
  const index = () => rows.forEach((r) => r.forEach((id, i) => pos.set(id, i)));
  index();
  // Barycentre sweeps reduce crossings.
  for (let pass = 0; pass < 4; pass++) {
    const down = pass % 2 === 0;
    const order = down ? rows.slice(1) : rows.slice(0, -1).reverse();
    for (const r of order) {
      const key = new Map(r.map((id) => {
        const nb = down ? preds.get(id)! : succs.get(id)!;
        return [id, nb.length ? nb.reduce((t, n) => t + pos.get(n)!, 0) / nb.length : pos.get(id)!];
      }));
      r.sort((a, b) => key.get(a)! - key.get(b)!);
      r.forEach((id, i) => pos.set(id, i));
    }
  }
  // A long layer wraps into side-by-side columns instead of one endless column.
  const perCol = (r: string[]) => (r.length > WRAP ? Math.ceil(r.length / Math.ceil(r.length / WRAP)) : r.length);
  const tallest = Math.max(...rows.map(perCol));
  const nodes = new Map<string, Placed>();
  let x = 0;
  rows.forEach((r) => {
    const per = Math.max(1, perCol(r));
    const cols = Math.ceil(r.length / per);
    r.forEach((id, i) => {
      const c = Math.floor(i / per), row = i % per;
      const inCol = c === cols - 1 ? r.length - c * per : per;
      const offset = ((tallest - inCol) * (NODE_H + GAP_Y)) / 2;
      nodes.set(id, { x: x + c * (NODE_W + COL_GAP), y: offset + row * (NODE_H + GAP_Y), w: NODE_W, h: NODE_H });
    });
    x += cols * NODE_W + (cols - 1) * COL_GAP + GAP_X;
  });
  return { nodes, frames: [], bounds: boundsOf(nodes, []), route: 'horizontal' };
}

function tree(spec: DiagramSpec): Layout {
  const ids = spec.nodes.map((n) => n.id);
  const dag = acyclic(ids, validEdges(spec));
  const indeg = new Map(ids.map((id) => [id, 0]));
  for (const [, b] of dag) indeg.set(b, indeg.get(b)! + 1);
  const children = new Map<string, string[]>(ids.map((id) => [id, []]));
  const seen = new Set<string>();
  const depth = new Map<string, number>();
  const roots = ids.filter((id) => indeg.get(id) === 0);
  const queue: string[] = [];
  const start = (r: string) => { seen.add(r); depth.set(r, 0); queue.push(r); };
  roots.forEach(start);
  const succ = new Map<string, string[]>(ids.map((id) => [id, []]));
  for (const [a, b] of dag) succ.get(a)!.push(b);
  const drain = () => {
    while (queue.length) {
      const u = queue.shift()!;
      for (const v of succ.get(u)!) {
        if (seen.has(v)) continue;
        seen.add(v); depth.set(v, depth.get(u)! + 1); children.get(u)!.push(v); queue.push(v);
      }
    }
  };
  drain();
  for (const id of ids) if (!seen.has(id)) { roots.push(id); start(id); drain(); }

  const nodes = new Map<string, Placed>();
  let slot = 0;
  const place = (id: string): number => {
    const kids = children.get(id)!;
    const x = kids.length ? kids.map(place).reduce((a, b) => a + b, 0) / kids.length : slot++ * (NODE_W + 24);
    nodes.set(id, { x, y: depth.get(id)! * (NODE_H + 64), w: NODE_W, h: NODE_H });
    return x;
  };
  roots.forEach(place);
  return { nodes, frames: [], bounds: boundsOf(nodes, []), route: 'vertical' };
}

function radial(spec: DiagramSpec): Layout {
  const ids = spec.nodes.map((n) => n.id);
  const adj = new Map<string, string[]>(ids.map((id) => [id, []]));
  for (const e of validEdges(spec)) { adj.get(e.from)!.push(e.to); adj.get(e.to)!.push(e.from); }
  const byDegree = [...ids].sort((a, b) => adj.get(b)!.length - adj.get(a)!.length);
  const children = new Map<string, string[]>(ids.map((id) => [id, []]));
  const depth = new Map<string, number>();
  const tops: string[] = [];
  for (const root of byDegree) {
    if (depth.has(root)) continue;
    tops.push(root);
    depth.set(root, 0);
    const queue = [root];
    while (queue.length) {
      const u = queue.shift()!;
      for (const v of adj.get(u)!) if (!depth.has(v)) { depth.set(v, depth.get(u)! + 1); children.get(u)!.push(v); queue.push(v); }
    }
  }
  // Several parts hang off an invisible centre, each one ring further out.
  const shift = tops.length > 1 ? 1 : 0;
  const leaves = new Map<string, number>();
  const countLeaves = (id: string): number => {
    const n = children.get(id)!.reduce((t, c) => t + countLeaves(c), 0) || 1;
    leaves.set(id, n);
    return n;
  };
  const total = tops.reduce((t, r) => t + countLeaves(r), 0);
  const ringCount = new Map<number, number>();
  for (const [id, d] of depth) ringCount.set(d + shift, (ringCount.get(d + shift) ?? 0) + (id ? 1 : 0));
  const ring = (d: number) => {
    if (d === 0) return 0;
    const n = ringCount.get(d) ?? 1;
    return Math.max(d * 190, (n * (NODE_W + 16)) / (2 * Math.PI));
  };
  const nodes = new Map<string, Placed>();
  const place = (id: string, a0: number, a1: number) => {
    const d = depth.get(id)! + shift;
    const a = (a0 + a1) / 2;
    const r = ring(d);
    nodes.set(id, { x: Math.cos(a) * r, y: Math.sin(a) * r, w: NODE_W, h: NODE_H });
    let cur = a0;
    for (const c of children.get(id)!) {
      const span = ((a1 - a0) * leaves.get(c)!) / leaves.get(id)!;
      place(c, cur, cur + span);
      cur += span;
    }
  };
  let cur = -Math.PI / 2;
  for (const r of tops) {
    const span = (2 * Math.PI * leaves.get(r)!) / total;
    place(r, cur, cur + span);
    cur += span;
  }
  return { nodes, frames: [], bounds: boundsOf(nodes, []), route: 'straight' };
}

function grid(spec: DiagramSpec): Layout {
  const label = new Map(spec.groups.map((g) => [g.id, g.label]));
  const buckets = new Map<string, string[]>();
  for (const n of spec.nodes) {
    const g = n.group ?? '';
    if (!buckets.has(g)) buckets.set(g, []);
    buckets.get(g)!.push(n.id);
  }
  const order = [...buckets.keys()].sort((a, b) => (a === '' ? 1 : b === '' ? -1 : 0));
  const nodes = new Map<string, Placed>();
  const frames: Frame[] = [];
  const maxRow = Math.max(1200, Math.sqrt(spec.nodes.length) * (NODE_W + 24) * 1.6);
  const pad = 18, head = 26;
  let x = 0, y = 0, rowH = 0;
  for (const g of order) {
    const list = buckets.get(g)!;
    const cols = Math.ceil(Math.sqrt(list.length));
    const w = cols * (NODE_W + 16) - 16 + pad * 2;
    const h = Math.ceil(list.length / cols) * (NODE_H + 16) - 16 + pad * 2 + head;
    if (x > 0 && x + w > maxRow) { x = 0; y += rowH + 28; rowH = 0; }
    list.forEach((id, i) => {
      const cx = x + pad + (i % cols) * (NODE_W + 16) + NODE_W / 2;
      const cy = y + head + pad + Math.floor(i / cols) * (NODE_H + 16) + NODE_H / 2;
      nodes.set(id, { x: cx, y: cy, w: NODE_W, h: NODE_H });
    });
    frames.push({ id: g || 'other', label: g ? label.get(g) ?? g : 'Other', x: x + w / 2, y: y + h / 2, w, h, depth: 0 });
    x += w + 28;
    rowH = Math.max(rowH, h);
  }
  const single = order.length === 1 && order[0] === '';
  return { nodes, frames: single ? [] : frames, bounds: boundsOf(nodes, frames), route: 'straight' };
}

interface Circle { id: string; r: number; x: number; y: number; group?: boolean }

/** Pack circles around the origin: spiral seed, then push overlaps apart. */
function pack(items: Circle[]): number {
  if (items.length === 0) return 20;
  items.sort((a, b) => b.r - a.r);
  const pad = 6;
  const mean = items.reduce((t, c) => t + c.r, 0) / items.length;
  const golden = Math.PI * (3 - Math.sqrt(5));
  items.forEach((c, i) => {
    const d = i === 0 ? 0 : mean * 2.1 * Math.sqrt(i);
    c.x = Math.cos(i * golden) * d;
    c.y = Math.sin(i * golden) * d;
  });
  const separate = () => {
    let moved = false;
    for (let i = 0; i < items.length; i++) {
      for (let j = i + 1; j < items.length; j++) {
        const a = items[i], b = items[j];
        let dx = b.x - a.x, dy = b.y - a.y;
        let d = Math.hypot(dx, dy);
        const min = a.r + b.r + pad;
        if (d >= min) continue;
        if (d < 0.01) { dx = 1; dy = 0; d = 1; }
        const push = (min - d) / 2;
        a.x -= (dx / d) * push; a.y -= (dy / d) * push;
        b.x += (dx / d) * push; b.y += (dy / d) * push;
        moved = true;
      }
    }
    return moved;
  };
  for (let iter = 0; iter < 80; iter++) {
    const moved = separate();
    for (const c of items) { c.x *= 0.985; c.y *= 0.985; }
    if (!moved && iter > 10) break;
  }
  // The pull towards the centre runs last above; end with separation only.
  for (let iter = 0; iter < 60 && separate(); iter++);
  const cx = items.reduce((t, c) => t + c.x, 0) / items.length;
  const cy = items.reduce((t, c) => t + c.y, 0) / items.length;
  for (const c of items) { c.x -= cx; c.y -= cy; }
  return Math.max(...items.map((c) => Math.hypot(c.x, c.y) + c.r)) + pad * 2;
}

function bubble(spec: DiagramSpec): Layout {
  const sizes = spec.nodes.map((n) => n.size ?? 0);
  const max = Math.max(...sizes, 0);
  const radius = (s: number | undefined) => (max > 0 ? 16 + 34 * Math.sqrt((s ?? 0) / max) : 26);
  const groupIds = new Set(spec.groups.map((g) => g.id));
  const parentOf = (gid: string) => {
    const p = spec.groups.find((g) => g.id === gid)?.parent;
    return p && groupIds.has(p) && p !== gid ? p : '';
  };
  const label = new Map(spec.groups.map((g) => [g.id, g.label]));
  const nodes = new Map<string, Placed>();
  const frames: Frame[] = [];
  const seen = new Set<string>();

  // Returns the members of `gid` packed around (0,0), and the enclosing radius.
  const build = (gid: string, depth: number): { r: number; place: (x: number, y: number) => void } => {
    seen.add(gid);
    const members: Array<Circle & { place?: (x: number, y: number) => void }> = [];
    for (const g of spec.groups) {
      if (parentOf(g.id) === gid && g.id !== gid && !seen.has(g.id)) {
        const inner = build(g.id, depth + 1);
        members.push({ id: g.id, r: inner.r, x: 0, y: 0, group: true, place: inner.place });
      }
    }
    for (const n of spec.nodes) {
      const g = n.group && groupIds.has(n.group) ? n.group : '';
      if (g === gid) members.push({ id: n.id, r: radius(n.size), x: 0, y: 0 });
    }
    const r = pack(members);
    return {
      r,
      place: (ox, oy) => {
        if (gid) frames.push({ id: gid, label: label.get(gid) ?? gid, x: ox, y: oy, w: r * 2, h: r * 2, r, depth });
        for (const m of members) {
          if (m.place) m.place(ox + m.x, oy + m.y);
          else nodes.set(m.id, { x: ox + m.x, y: oy + m.y, w: m.r * 2, h: m.r * 2, r: m.r });
        }
      },
    };
  };
  build('', 0).place(0, 0);
  frames.sort((a, b) => a.depth - b.depth);
  return { nodes, frames, bounds: boundsOf(nodes, frames), route: 'straight' };
}

export function layoutOf(spec: DiagramSpec): Layout {
  switch (spec.layout) {
    case 'tree': return tree(spec);
    case 'radial': return radial(spec);
    case 'grid': return grid(spec);
    case 'bubble': return bubble(spec);
    default: return layered(spec);
  }
}

/** Where a line from a node's centre towards (tx, ty) leaves its outline. */
export function exitPoint(p: Placed, tx: number, ty: number): [number, number] {
  const dx = tx - p.x, dy = ty - p.y;
  if (p.r != null) {
    const d = Math.hypot(dx, dy) || 1;
    return [p.x + (dx / d) * p.r, p.y + (dy / d) * p.r];
  }
  const sx = dx === 0 ? Infinity : p.w / 2 / Math.abs(dx);
  const sy = dy === 0 ? Infinity : p.h / 2 / Math.abs(dy);
  const s = Math.min(sx, sy, 1);
  return [p.x + dx * s, p.y + dy * s];
}
