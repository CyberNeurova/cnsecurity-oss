// The project graph: what recon recorded and what was found, as nodes and
// links, built on the page from the project's own data (no model call).
//
//   target → host → service (port) → page → finding
//                 ↘ technology (shared: every host or page that runs it)
//   host → endpoint the run's browser called (traffic, in a session)
//
// It is drawn by the same viewer as the agent's diagrams (DiagramView).

import type { DiagramEdge, DiagramLayout, DiagramNode, DiagramSpec, Finding, ProjectAsset, TrafficRow } from '../api/types';
import type { Action } from '../state/mission';
import { SEVERITIES, severityOf } from './format';
import { t } from './i18n';

export type Layer = 'services' | 'pages' | 'tech' | 'findings' | 'traffic';

export interface GraphOptions {
  /** What the centre node is called (the project's target). */
  root: string;
  layers: Set<Layer>;
  /** Only this host and what hangs off it. */
  host?: string | null;
  /** Findings at or above this severity. */
  minSeverity?: string;
  layout: DiagramLayout;
}

/** Caps that keep a big project readable; what is left out shows as a "+N more" node.
 * One host on its own shows more of itself. */
const CAPS = { hosts: 80, pagesPerHost: 12, endpointsPerHost: 10, tech: 30, findings: 200 };
const ONE_HOST = { ...CAPS, pagesPerHost: 80, endpointsPerHost: 40 };

const RANK: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

/** The host of a URL or a bare name, lower case; null when it has none. */
export function hostOf(target: string | undefined | null): string | null {
  const v = (target ?? '').trim();
  if (!v) return null;
  try { return new URL(v.includes('://') ? v : 'https://' + v).hostname.toLowerCase() || null; } catch { return null; }
}

/** A URL without its fragment and trailing slash, for matching. */
function norm(u: string): string {
  try {
    const x = new URL(u.includes('://') ? u : 'https://' + u);
    x.hash = '';
    return (x.origin + x.pathname).replace(/\/+$/, '').toLowerCase() + x.search;
  } catch { return u.trim().replace(/\/+$/, '').toLowerCase(); }
}

function portOf(u: string): number | null {
  try {
    const x = new URL(u);
    return x.port ? Number(x.port) : x.protocol === 'https:' ? 443 : x.protocol === 'http:' ? 80 : null;
  } catch { return null; }
}

function pathOf(u: string): string {
  try { const x = new URL(u); return (x.pathname || '/') + x.search; } catch { return u; }
}

/** Every host the graph can show, worst finding first (for the host picker). */
export function hostsOf(assets: ProjectAsset[], findings: Finding[]): string[] {
  const worst = new Map<string, number>();
  const size = new Map<string, number>();
  for (const a of assets) { size.set(a.host, (size.get(a.host) ?? 0) + 1); if (!worst.has(a.host)) worst.set(a.host, 0); }
  for (const f of findings) {
    const h = hostOf(f.target);
    if (h && worst.has(h)) worst.set(h, Math.max(worst.get(h)!, RANK[severityOf(f.severity)] ?? 0));
  }
  return [...worst.keys()].sort((a, b) => worst.get(b)! - worst.get(a)! || (size.get(b) ?? 0) - (size.get(a) ?? 0) || a.localeCompare(b));
}

export function buildGraph(assets: ProjectAsset[], findings: Finding[], traffic: TrafficRow[], o: GraphOptions): DiagramSpec {
  const nodes = new Map<string, DiagramNode>();
  const edges: DiagramEdge[] = [];
  const seenEdge = new Set<string>();
  const add = (n: DiagramNode) => { if (!nodes.has(n.id)) nodes.set(n.id, n); return n.id; };
  const link = (from: string, to: string, e: Partial<DiagramEdge> = {}) => {
    const k = from + '\u0000' + to;
    if (from === to || seenEdge.has(k)) return;
    seenEdge.add(k);
    edges.push({ from, to, ...e });
  };
  const has = (l: Layer) => o.layers.has(l);
  const floor = RANK[o.minSeverity ?? 'info'] ?? 1;
  const caps = o.host ? ONE_HOST : CAPS;
  const n = (v: number) => String(v);

  const ROOT = 'root';
  const rootHost = hostOf(o.root);
  add({ id: ROOT, label: o.root, kind: t('graph.target') });

  // Hosts, with what recon recorded on each.
  const byHost = new Map<string, ProjectAsset[]>();
  for (const a of assets) {
    if (o.host && a.host !== o.host) continue;
    const l = byHost.get(a.host) ?? [];
    l.push(a);
    byHost.set(a.host, l);
  }
  const shownFindings = findings.filter((f) => (RANK[severityOf(f.severity)] ?? 1) >= floor && (!o.host || hostOf(f.target) === o.host));
  const worst = new Map<string, string>();
  for (const f of shownFindings) {
    const h = hostOf(f.target);
    if (!h) continue;
    const s = severityOf(f.severity);
    if ((RANK[s] ?? 0) > (RANK[worst.get(h) ?? ''] ?? 0)) worst.set(h, s);
  }
  const order = hostsOf(assets.filter((a) => byHost.has(a.host)), shownFindings);
  const hosts = order.slice(0, caps.hosts);
  if (order.length > hosts.length) add({ id: 'more:hosts', label: t('graph.moreHosts', { n: n(order.length - hosts.length) }), kind: t('graph.notShown') }), link(ROOT, 'more:hosts', { style: 'dashed' });

  const hostId = (h: string) => 'h:' + h;
  const pageIds = new Map<string, string>(); // normalised URL → node id
  const techUse = new Map<string, Set<string>>(); // technology → nodes that run it

  for (const h of hosts) {
    const list = byHost.get(h) ?? [];
    const services = list.filter((a) => a.kind === 'service').sort((a, b) => (a.port ?? 0) - (b.port ?? 0));
    const pages = list.filter((a) => a.kind === 'url');
    const hostAsset = list.find((a) => a.kind === 'host');
    const leads = list.reduce((n, a) => n + a.leads.length, 0);
    const done = list.reduce((n, a) => n + Object.keys(a.tested).length, 0);
    const missing = list.reduce((n, a) => n + a.missing.length, 0);
    const id = add({
      id: hostId(h), label: h,
      kind: [services.length ? (services.length === 1 ? t('graph.serviceOne') : t('graph.services', { n: n(services.length) })) : '', pages.length ? (pages.length === 1 ? t('graph.pageOne') : t('graph.pages', { n: n(pages.length) })) : ''].filter(Boolean).join(' · ') || t('graph.host'),
      status: worst.get(h),
      note: [hostAsset?.product, leads ? t('graph.leads', { n: n(leads) }) : '', done ? t('graph.checks', { done: n(done), todo: n(missing) }) : ''].filter(Boolean).join(' · ') || undefined,
      ref: { url: 'https://' + h },
    });
    link(ROOT, id);
    for (const x of list.flatMap((a) => (a.kind === 'url' ? [] : a.tech))) (techUse.get(x) ?? techUse.set(x, new Set()).get(x)!).add(id);

    const serviceId = new Map<number, string>();
    if (has('services')) {
      for (const s of services) {
        const sid = add({
          id: `s:${h}:${s.port}`, label: `:${s.port}${s.service ? ' ' + s.service : ''}`,
          kind: s.product ?? t('graph.service'), note: s.leads.length ? s.leads.join('\n') : undefined,
        });
        if (s.port != null) serviceId.set(s.port, sid);
        link(id, sid);
      }
    }
    if (has('pages')) {
      // Pages with findings first, then errors, then the shortest paths.
      const hot = new Set(shownFindings.map((f) => norm(f.target ?? '')));
      const sorted = [...pages].sort((a, b) => Number(hot.has(norm(b.url ?? ''))) - Number(hot.has(norm(a.url ?? '')))
        || (b.status ?? 0) - (a.status ?? 0) || (a.url ?? '').length - (b.url ?? '').length);
      for (const p of sorted.slice(0, caps.pagesPerHost)) {
        if (!p.url) continue;
        const pid = add({
          id: 'u:' + norm(p.url), label: pathOf(p.url),
          kind: [p.status != null ? String(p.status) : '', p.title ?? ''].filter(Boolean).join(' · ') || t('graph.page'),
          note: p.tech.length ? p.tech.join(', ') : undefined,
          ref: { url: p.url },
        });
        pageIds.set(norm(p.url), pid);
        const port = portOf(p.url);
        link(port != null && serviceId.has(port) ? serviceId.get(port)! : id, pid);
        for (const x of p.tech) (techUse.get(x) ?? techUse.set(x, new Set()).get(x)!).add(pid);
      }
      if (sorted.length > caps.pagesPerHost) {
        const mid = add({ id: 'more:p:' + h, label: t('graph.morePages', { n: n(sorted.length - caps.pagesPerHost) }), kind: t('graph.notShown') });
        link(id, mid, { style: 'dashed' });
      }
    }
  }

  // Technologies: one node each, linked to everything that runs it, so a
  // shared stack (one framework on many hosts) shows as one hub.
  if (has('tech')) {
    const top = [...techUse.entries()].sort((a, b) => b[1].size - a[1].size || a[0].localeCompare(b[0])).slice(0, caps.tech);
    for (const [x, users] of top) {
      const tid = add({ id: 't:' + x.toLowerCase(), label: x, kind: t('graph.technology', { n: n(users.size) }), group: 'tech' });
      for (const u of users) link(u, tid, { style: 'dashed' });
    }
  }

  // What the run's browser called (before the findings, so a finding on a
  // host only the traffic knows hangs off that host, not the target).: endpoints per host, thicker for more calls.
  // Hosts recon never recorded show as third parties.
  if (has('traffic') && traffic.length) {
    const per = new Map<string, Map<string, { n: number; first: number; method: string; path: string; bad: boolean }>>();
    for (const r of traffic) {
      const h = hostOf(r.url);
      if (!h || (o.host && h !== o.host)) continue;
      const key = r.method + ' ' + pathOf(r.url).split('?')[0];
      const m = per.get(h) ?? new Map();
      const e = m.get(key) ?? { n: 0, first: r.n, method: r.method, path: pathOf(r.url).split('?')[0], bad: false };
      e.n += 1;
      e.bad ||= Boolean(r.failed) || (r.status ?? 0) >= 500;
      m.set(key, e);
      per.set(h, m);
    }
    for (const [h, m] of per) {
      let hid = hostId(h);
      if (!nodes.has(hid)) {
        // The target's own host (or one under it) is the target, not a third party.
        const own = rootHost !== null && (h === rootHost || h.endsWith('.' + rootHost));
        hid = own ? add({ id: hid, label: h, kind: t('graph.host') }) : add({ id: hid, label: h, kind: t('graph.thirdParty'), group: 'third' });
        link(ROOT, hid, own ? {} : { style: 'dashed', label: t('graph.called') });
      }
      const list = [...m.values()].sort((a, b) => b.n - a.n);
      for (const e of list.slice(0, caps.endpointsPerHost)) {
        const eid = add({
          id: `e:${h}:${e.method} ${e.path}`, label: `${e.method} ${e.path}`, kind: e.n === 1 ? t('graph.requestOne') : t('graph.requestOther', { n: n(e.n) }),
          status: e.bad ? 'failed' : undefined, ref: { exchange: String(e.first) },
        });
        link(hid, eid, { style: 'flow', value: e.n });
      }
      if (list.length > caps.endpointsPerHost) link(hid, add({ id: 'more:e:' + h, label: t('graph.moreEndpoints', { n: n(list.length - caps.endpointsPerHost) }), kind: t('graph.notShown') }), { style: 'dashed' });
    }
  }

  // Findings, on the most precise thing they name: the page, else the host,
  // else the target.
  if (has('findings')) {
    const sorted = [...shownFindings].sort((a, b) => (RANK[severityOf(b.severity)] ?? 0) - (RANK[severityOf(a.severity)] ?? 0));
    for (const [i, f] of sorted.slice(0, caps.findings).entries()) {
      const s = severityOf(f.severity);
      const fid = add({
        id: 'f:' + (f.id ?? i), label: f.title ?? t('graph.finding'), kind: s + (f.category ? ' · ' + f.category : ''), status: s,
        note: [f.target, f.status && f.status !== 'new' ? f.status : '', (f.description ?? '').slice(0, 280)].filter(Boolean).join('\n'),
        ref: f.id ? { finding: f.id } : f.target ? { url: f.target } : undefined,
      });
      const target = norm(f.target ?? '');
      let at: string | undefined = pageIds.get(target);
      if (!at && target) {
        // The longest page that the finding's URL starts with.
        let best = '';
        for (const [u, pid] of pageIds) if (target.startsWith(u) && u.length > best.length) { best = u; at = pid; }
      }
      const h = hostOf(f.target);
      if (!at && h && nodes.has(hostId(h))) at = hostId(h);
      link(at ?? ROOT, fid);
    }
    if (sorted.length > caps.findings) link(ROOT, add({ id: 'more:f', label: t('graph.moreFindings', { n: n(sorted.length - caps.findings) }), kind: t('graph.notShown') }), { style: 'dashed' });
  }

  const groups = [
    ...([...nodes.values()].some((n) => n.group === 'tech') ? [{ id: 'tech', label: t('graph.layer.tech') }] : []),
    ...([...nodes.values()].some((n) => n.group === 'third') ? [{ id: 'third', label: t('graph.groupThird') }] : []),
  ];
  return { id: 'project-graph', kind: 'diagram', title: o.root, layout: o.layout, mode: 'replace', nodes: [...nodes.values()], edges, groups };
}

/** What the graph is about: what was mapped, what was found, or what went wrong. */
export type GraphMode = 'surface' | 'findings' | 'failures';

/** The findings as a graph: severity → category → each issue, and the hosts it
 * touches (shared, so one host with many issues shows as a hub). */
export function buildFindingsGraph(findings: Finding[], o: { root: string; host?: string | null; minSeverity?: string; layout: DiagramLayout }): DiagramSpec {
  const floor = RANK[o.minSeverity ?? 'info'] ?? 1;
  const shown = findings
    .filter((f) => (RANK[severityOf(f.severity)] ?? 1) >= floor && (!o.host || hostOf(f.target) === o.host))
    .sort((a, b) => (RANK[severityOf(b.severity)] ?? 0) - (RANK[severityOf(a.severity)] ?? 0));
  const nodes: DiagramNode[] = [{ id: 'root', label: o.root, kind: shown.length === 1 ? t('graph.issueOne') : t('graph.issues', { n: String(shown.length) }) }];
  const edges: DiagramEdge[] = [];
  const have = new Set(['root']);
  const add = (n: DiagramNode) => { if (!have.has(n.id)) { have.add(n.id); nodes.push(n); } return n.id; };
  const count = (pred: (f: Finding) => boolean) => shown.filter(pred).length;
  const plural = (n: number) => (n === 1 ? t('graph.issueOne') : t('graph.issues', { n: String(n) }));
  for (const [i, f] of shown.slice(0, CAPS.findings).entries()) {
    const sev = severityOf(f.severity);
    const cat = (f.category ?? '').trim() || t('graph.uncategorised');
    const sid = 'sev:' + sev;
    if (!have.has(sid)) { add({ id: sid, label: t(`findings.sev.${sev}` as Parameters<typeof t>[0]), kind: plural(count((x) => severityOf(x.severity) === sev)), status: sev }); edges.push({ from: 'root', to: sid }); }
    const cid = `cat:${sev}:${cat}`;
    if (!have.has(cid)) { add({ id: cid, label: cat, kind: plural(count((x) => severityOf(x.severity) === sev && ((x.category ?? '').trim() || t('graph.uncategorised')) === cat)), status: sev }); edges.push({ from: sid, to: cid }); }
    const fid = add({
      id: 'f:' + (f.id ?? i), label: f.title ?? t('graph.finding'),
      kind: [f.cvss_score != null ? `CVSS ${f.cvss_score}` : '', f.status && f.status !== 'new' ? f.status : '', f.target ?? ''].filter(Boolean).join(' · ') || sev,
      status: sev,
      note: [f.target, (f.description ?? '').slice(0, 400), f.remediation ? `Fix: ${f.remediation.slice(0, 240)}` : ''].filter(Boolean).join('\n'),
      ref: f.id ? { finding: f.id } : f.target ? { url: f.target } : undefined,
    });
    edges.push({ from: cid, to: fid });
    const h = hostOf(f.target);
    if (h) { const hid = add({ id: 'h:' + h, label: h, kind: t('graph.host'), group: 'host' }); edges.push({ from: fid, to: hid, style: 'dashed' }); }
  }
  if (shown.length > CAPS.findings) { add({ id: 'more:f', label: t('graph.moreFindings', { n: String(shown.length - CAPS.findings) }), kind: t('graph.notShown') }); edges.push({ from: 'root', to: 'more:f', style: 'dashed' }); }
  const groups = nodes.some((n) => n.group === 'host') ? [{ id: 'host', label: t('graph.host') }] : [];
  return { id: 'findings-graph', kind: 'diagram', title: o.root, layout: o.layout, mode: 'replace', nodes, edges, groups };
}

/** Why a step failed, in a word: which rule stopped it, or an error of its own. */
function failureKind(a: Action): string {
  const m = (a.detail?.kind === 'error' ? a.detail.message : a.detail?.kind === 'output' ? a.detail.stderr : a.tail.join('\n')).toLowerCase();
  if (m.includes('not recorded')) return 'finding check';
  if (m.includes('only through') || m.includes("person's part") || m.includes('outside the focus')) return 'write rule';
  if (m.includes('denied') || m.includes('declined')) return 'denied';
  if (m.includes('not allowed') || m.includes('out of scope') || m.includes('scope')) return 'scope';
  if (m.includes('bad args') || m.includes('missing field')) return 'bad arguments';
  if (a.detail?.kind === 'output') return 'command failed';
  return 'error';
}

/** The failed steps as a graph: why they failed → each step, with its goal. */
export function buildFailuresGraph(failed: Action[], o: { root: string; layout: DiagramLayout }): DiagramSpec {
  const nodes: DiagramNode[] = [{ id: 'root', label: o.root, kind: failed.length === 1 ? t('graph.failedOne') : t('graph.failedSteps', { n: String(failed.length) }), status: failed.length ? 'failed' : undefined }];
  const edges: DiagramEdge[] = [];
  const kinds = new Map<string, Action[]>();
  for (const a of failed) { const k = failureKind(a); (kinds.get(k) ?? kinds.set(k, []).get(k)!).push(a); }
  for (const [k, list] of [...kinds.entries()].sort((a, b) => b[1].length - a[1].length)) {
    const kid = 'k:' + k;
    nodes.push({ id: kid, label: k, kind: list.length === 1 ? t('graph.failedOne') : t('graph.failedSteps', { n: String(list.length) }), status: 'failed' });
    edges.push({ from: 'root', to: kid });
    const tools = new Map<string, Action[]>();
    for (const a of list) (tools.get(a.name) ?? tools.set(a.name, []).get(a.name)!).push(a);
    for (const [tool, steps] of tools) {
      const tid = `t:${k}:${tool}`;
      nodes.push({ id: tid, label: tool, kind: steps.length === 1 ? t('graph.failedOne') : t('graph.failedSteps', { n: String(steps.length) }), group: 'tool' });
      edges.push({ from: kid, to: tid });
      for (const a of steps.slice(0, 40)) {
        const err = a.detail?.kind === 'error' ? a.detail.message : a.detail?.kind === 'output' ? (a.detail.stderr || a.detail.command) : a.tail.join('\n');
        nodes.push({ id: 'a:' + a.id + ':' + a.added, label: a.label || a.target || a.name, kind: a.goal ? a.goal.slice(0, 60) : tool, status: 'failed', note: [a.goal ? `Goal: ${a.goal}` : '', err.slice(0, 600)].filter(Boolean).join('\n') });
        edges.push({ from: tid, to: 'a:' + a.id + ':' + a.added });
      }
    }
  }
  const groups = nodes.some((n) => n.group === 'tool') ? [{ id: 'tool', label: 'Tool' }] : [];
  return { id: 'failures-graph', kind: 'diagram', title: o.root, layout: o.layout, mode: 'replace', nodes, edges, groups };
}

/** The severities a filter offers, most severe first. */
export const SEVERITY_FLOORS = SEVERITIES;
