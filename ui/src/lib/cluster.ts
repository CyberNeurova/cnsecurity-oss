// Many items hanging off one node (a host with 30 findings and 90 endpoints)
// fold into groups — by severity, group or path — that open on a click. Any
// diagram gets this: the project graph and the ones agents draw.
import type { DiagramEdge, DiagramNode, DiagramSpec } from '../api/types';
import { t } from './i18n';

/** More leaves than this under one node, and they fold. */
export const MAX_FAN = 8;
/** A group needs at least this many items to fold; fewer stay as they are. */
const MIN_GROUP = 3;

const SEVERITY = ['critical', 'high', 'medium', 'low', 'info'];

/** What a leaf folds under: its severity, its group, its path's first part, or its kind. */
function bucketOf(n: DiagramNode): string {
  const st = (n.status ?? '').toLowerCase();
  if (SEVERITY.includes(st)) return st;
  if (n.group) return n.group;
  const path = /^[A-Z]+ (\/[^/?#]*)/.exec(n.label);
  if (path) return path[1] || '/';
  const k = (n.kind ?? '').split(/[·,]/)[0].trim();
  return k || 'other';
}

const titleOf = (key: string) => (SEVERITY.includes(key) ? key[0].toUpperCase() + key.slice(1) : key);

export const isCluster = (id: string) => id.startsWith('cl:');

/**
 * `spec` with big fan-outs folded. A folded group is one node ("High · 9");
 * an opened one stays as a node with its items under it, so a click folds it again.
 */
export function clusterSpec(spec: DiagramSpec, opened: ReadonlySet<string>): DiagramSpec {
  const degree = new Map<string, number>();
  const out = new Map<string, string[]>();
  for (const e of spec.edges) {
    degree.set(e.from, (degree.get(e.from) ?? 0) + 1);
    degree.set(e.to, (degree.get(e.to) ?? 0) + 1);
    out.set(e.from, [...(out.get(e.from) ?? []), e.to]);
  }
  const byId = new Map(spec.nodes.map((n) => [n.id, n]));
  // Leaves: one edge only, the one from their parent.
  const hidden = new Set<string>();
  const extraNodes: DiagramNode[] = [];
  const rewired = new Map<string, string>(); // leaf -> its group's node
  const extraEdges: DiagramEdge[] = [];
  for (const [parent, kids] of out) {
    const leaves = kids.filter((k) => degree.get(k) === 1 && !k.startsWith('more:') && byId.has(k));
    if (leaves.length <= MAX_FAN) continue;
    const buckets = new Map<string, string[]>();
    for (const l of leaves) {
      const key = bucketOf(byId.get(l)!);
      buckets.set(key, [...(buckets.get(key) ?? []), l]);
    }
    for (const [key, items] of buckets) {
      if (items.length < MIN_GROUP) continue;
      const id = `cl:${parent}:${key}`;
      const open = opened.has(id);
      extraNodes.push({
        id,
        label: `${titleOf(key)} · ${items.length}`,
        kind: open ? t('diagram.clusterFold') : t('diagram.clusterOpen'),
        status: SEVERITY.includes(key) ? key : undefined,
        group: byId.get(items[0])!.group,
        // What's inside, for the lens: the first few names.
        note: items.slice(0, 8).map((l) => '• ' + byId.get(l)!.label).join('\n') + (items.length > 8 ? `\n${t('diagram.andMore', { n: items.length - 8 })}` : ''),
      });
      extraEdges.push({ from: parent, to: id });
      for (const l of items) {
        if (open) rewired.set(l, id);
        else hidden.add(l);
      }
    }
  }
  if (!extraNodes.length) return spec;
  const nodes = [...spec.nodes.filter((n) => !hidden.has(n.id)), ...extraNodes];
  const edges = [
    ...spec.edges
      .filter((e) => !hidden.has(e.to) && !hidden.has(e.from))
      .map((e) => (rewired.has(e.to) ? { ...e, from: rewired.get(e.to)! } : e)),
    ...extraEdges,
  ];
  return { ...spec, nodes, edges };
}
