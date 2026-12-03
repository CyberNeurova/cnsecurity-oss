import { useMemo, useState } from 'react';
import type { Finding, ProjectAsset, ProjectAssets } from '../api/types';
import { SEVERITIES, severityOf } from '../lib/format';
import { locale, t } from '../lib/i18n';
import { Icon } from './Icon';

type Sev = (typeof SEVERITIES)[number];
const RANK: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

function hostOf(target: string | undefined): string | null {
  if (!target) return null;
  try { return new URL(target.includes('://') ? target : 'https://' + target).hostname.toLowerCase(); } catch { return null; }
}

interface HostRow {
  host: string;
  services: ProjectAsset[];
  pages: ProjectAsset[];
  tech: string[];
  findings: number;
  worst: Sev | null;
  first: number;
}

/** Everything recon found, grouped by host, with the findings on each. */
function byHost(assets: ProjectAsset[], findings: Finding[]): HostRow[] {
  const rows = new Map<string, HostRow>();
  const row = (h: string, at: number) => {
    let r = rows.get(h);
    if (!r) { r = { host: h, services: [], pages: [], tech: [], findings: 0, worst: null, first: at }; rows.set(h, r); }
    r.first = Math.min(r.first, at || r.first);
    return r;
  };
  for (const a of assets) {
    const r = row(a.host, a.first_seen ?? 0);
    if (a.kind === 'service') r.services.push(a);
    if (a.kind === 'url') r.pages.push(a);
    for (const x of a.tech) if (!r.tech.includes(x)) r.tech.push(x);
  }
  for (const f of findings) {
    const h = hostOf(f.target);
    const r = h ? rows.get(h) : undefined;
    if (!r) continue;
    r.findings += 1;
    const s = severityOf(f.severity) as Sev;
    if (!r.worst || (RANK[s] ?? 0) > (RANK[r.worst] ?? 0)) r.worst = s;
  }
  return [...rows.values()].sort((a, b) => (RANK[b.worst ?? ''] ?? 0) - (RANK[a.worst ?? ''] ?? 0)
    || b.services.length + b.pages.length - (a.services.length + a.pages.length) || a.host.localeCompare(b.host));
}

/** Labelled bars, largest first. */
function Bars({ title, data, empty }: { title: string; data: [string, number][]; empty?: string }) {
  const max = Math.max(1, ...data.map(([, n]) => n));
  return (
    <figure className="rb-chart">
      <figcaption>{title}</figcaption>
      {data.length === 0 ? <p className="hint">{empty ?? t('recon.none')}</p> : (
        <ul className="rb-bars">
          {data.map(([k, n]) => (
            <li key={k} title={`${k}: ${n}`}>
              <span className="rb-k">{k}</span>
              <span className="rb-bar"><i style={{ width: `${(n / max) * 100}%` }} /></span>
              <b>{n.toLocaleString(locale())}</b>
            </li>
          ))}
        </ul>
      )}
    </figure>
  );
}

/** How many assets were known over the run: a line from first sightings. */
function Growth({ assets }: { assets: ProjectAsset[] }) {
  const times = assets.map((a) => a.first_seen ?? 0).filter((x) => x > 0).sort((a, b) => a - b);
  if (times.length < 2 || times[times.length - 1] - times[0] < 30) return null;
  const w = 320, h = 90, pad = 6;
  const t0 = times[0], span = times[times.length - 1] - t0;
  const pts = times.map((x, i) => `${pad + ((x - t0) / span) * (w - 2 * pad)},${h - pad - ((i + 1) / times.length) * (h - 2 * pad)}`);
  return (
    <figure className="rb-chart">
      <figcaption>{t('recon.overTime')}</figcaption>
      <svg viewBox={`0 0 ${w} ${h}`} className="rb-line" role="img" aria-label={t('recon.overTime')}>
        <polyline points={[`${pad},${h - pad}`, ...pts].join(' ')} />
      </svg>
      <p className="hint">{t('recon.overTimeHint', { n: times.length, min: Math.max(1, Math.round(span / 60)) })}</p>
    </figure>
  );
}

/** The scope at the centre, each host around it (bigger with more found on
 * it, coloured by its worst finding), its open services as dots. */
function AssetMap({ rows, root, onPick, picked }: { rows: HostRow[]; root: string; onPick: (h: string | null) => void; picked: string | null }) {
  const shown = rows.slice(0, 36);
  const w = 640, h = 420, cx = w / 2, cy = h / 2;
  const R = Math.min(cx, cy) - 50;
  return (
    <figure className="rb-map">
      <svg viewBox={`0 0 ${w} ${h}`} role="img" aria-label={t('recon.map')}>
        {shown.map((r, i) => {
          const a = (i / shown.length) * Math.PI * 2 - Math.PI / 2;
          const x = cx + Math.cos(a) * R, y = cy + Math.sin(a) * R;
          return <line key={'l' + r.host} x1={cx} y1={cy} x2={x} y2={y} className="rb-edge" />;
        })}
        <circle cx={cx} cy={cy} r={22} className="rb-root" />
        <text x={cx} y={cy + 38} textAnchor="middle" className="rb-root-t">{root.length > 28 ? root.slice(0, 27) + '…' : root}</text>
        {shown.map((r, i) => {
          const a = (i / shown.length) * Math.PI * 2 - Math.PI / 2;
          const x = cx + Math.cos(a) * R, y = cy + Math.sin(a) * R;
          const size = 6 + Math.min(12, Math.sqrt(r.services.length + r.pages.length) * 3);
          const label = r.host.length > 22 ? r.host.slice(0, 21) + '…' : r.host;
          const below = y > cy;
          return (
            <g key={r.host} className={'rb-node sev-' + (r.worst ?? 'none') + (picked === r.host ? ' on' : '')} role="button" tabIndex={0}
               onClick={() => onPick(picked === r.host ? null : r.host)}
               onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onPick(picked === r.host ? null : r.host); } }}>
              <title>{`${r.host} · ${t('recon.nodeTip', { s: r.services.length, p: r.pages.length, f: r.findings })}`}</title>
              {r.services.slice(0, 8).map((s, k) => {
                // Open services: dots on the inside of the host, towards the scope.
                const b = a + ((k - (Math.min(8, r.services.length) - 1) / 2) * 0.1);
                return <circle key={s.key} cx={cx + Math.cos(b) * (R - size - 9)} cy={cy + Math.sin(b) * (R - size - 9)} r={3} className="rb-port" />;
              })}
              <circle cx={x} cy={y} r={size} />
              {/* The name on the outside, away from the lines. */}
              <text x={x + Math.cos(a) * (size + 6)} y={y + Math.sin(a) * (size + 6) + (below ? 10 : Math.abs(Math.cos(a)) > 0.3 ? 4 : -2)}
                    textAnchor={Math.cos(a) > 0.3 ? 'start' : Math.cos(a) < -0.3 ? 'end' : 'middle'}>{label}</text>
            </g>
          );
        })}
      </svg>
      {rows.length > shown.length && <figcaption className="hint">{t('recon.mapMore', { n: rows.length - shown.length })}</figcaption>}
    </figure>
  );
}

function HostCard({ r }: { r: HostRow }) {
  const ports = r.services.map((s) => s.port).filter((p): p is number => p != null).sort((a, b) => a - b);
  return (
    <li className={'rb-host sev-' + (r.worst ?? 'none')}>
      <div className="rb-host-head">
        <span className="mono">{r.host}</span>
        {r.findings > 0 && <span className={'sev sev-' + r.worst}>{t(r.findings === 1 ? 'recon.findingOne' : 'recon.findingOther', { n: r.findings })}</span>}
      </div>
      {ports.length > 0 && (
        <div className="rb-chips">{ports.slice(0, 16).map((p) => {
          const s = r.services.find((x) => x.port === p);
          return <span key={p} className="chip" title={s?.product ?? s?.service ?? ''}>{p}{s?.product ? ` · ${s.product.split(' ')[0]}` : ''}</span>;
        })}{ports.length > 16 && <span className="hint">+{ports.length - 16}</span>}</div>
      )}
      {r.pages.length > 0 && (
        <ul className="rb-pages">
          {r.pages.slice(0, 5).map((p) => (
            <li key={p.key}>
              {p.status != null && <span className={'rb-status s' + String(p.status)[0]}>{p.status}</span>}
              <span className="mono" title={p.url ?? ''}>{(p.url ?? '').replace(/^https?:\/\//, '')}</span>
              {p.title && <small className="hint">{p.title}</small>}
            </li>
          ))}
          {r.pages.length > 5 && <li className="hint">{t('recon.morePages', { n: r.pages.length - 5 })}</li>}
        </ul>
      )}
      {r.tech.length > 0 && <div className="rb-chips">{r.tech.slice(0, 10).map((x) => <span key={x} className="pg-tag">{x}</span>)}</div>}
    </li>
  );
}

/** What recon has found, as the run finds it: counts, the asset map, charts,
 * and each host with its services, pages, technologies and findings. */
export function ReconBoard({ data, findings, root, live, onGraph }: { data: ProjectAssets | null; findings: Finding[]; root: string; live?: boolean; onGraph?: () => void }) {
  const [picked, setPicked] = useState<string | null>(null);
  const assets = useMemo(() => data?.assets ?? [], [data]);
  const rows = useMemo(() => byHost(assets, findings), [assets, findings]);
  const charts = useMemo(() => {
    const count = (xs: string[]) => {
      const m = new Map<string, number>();
      for (const x of xs) m.set(x, (m.get(x) ?? 0) + 1);
      return [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10);
    };
    const services = assets.filter((a) => a.kind === 'service');
    const pages = assets.filter((a) => a.kind === 'url');
    return {
      ports: count(services.map((s) => `${s.port}${s.product ? ' ' + s.product.split(' ')[0] : ''}`)),
      status: count(pages.filter((p) => p.status != null).map((p) => `${String(p.status)[0]}xx`)).sort((a, b) => a[0].localeCompare(b[0])),
      tech: count(assets.flatMap((a) => a.tech)),
      severity: SEVERITIES.map((s) => [s, findings.filter((f) => severityOf(f.severity) === s).length] as [string, number]).filter(([, n]) => n > 0),
    };
  }, [assets, findings]);

  if (!data || data.total === 0) {
    return (
      <div className="rb-empty">
        <Icon name="target" size={18} />
        <b>{live ? t('recon.waiting') : t('recon.emptyTitle')}</b>
        <span className="hint">{t('recon.emptyHint')}</span>
      </div>
    );
  }
  const s = data.summary;
  const pct = s.checks_expected ? Math.round((100 * s.checks_done) / s.checks_expected) : 0;
  const tech = new Set(assets.flatMap((a) => a.tech)).size;
  const shownRows = picked ? rows.filter((r) => r.host === picked) : rows.slice(0, 24);

  return (
    <div className="rb">
      <dl className="rb-tiles">
        <div><dt>{t('recon.hosts')}</dt><dd>{s.hosts.toLocaleString(locale())}</dd></div>
        <div><dt>{t('recon.services')}</dt><dd>{s.services.toLocaleString(locale())}</dd></div>
        <div><dt>{t('recon.pages')}</dt><dd>{s.urls.toLocaleString(locale())}</dd></div>
        <div><dt>{t('recon.tech')}</dt><dd>{tech.toLocaleString(locale())}</dd></div>
        <div><dt>{t('recon.findings')}</dt><dd>{findings.length.toLocaleString(locale())}</dd></div>
        {s.checks_expected > 0 && <div><dt>{t('recon.checked')}</dt><dd>{pct}%</dd><span className="cov-bar"><i style={{ width: `${pct}%` }} /></span></div>}
        {live && <span className="pill sm run rb-live"><span className="dot" />{t('recon.live')}</span>}
        {onGraph && <button type="button" className="btn outline small rb-graph" onClick={onGraph}><Icon name="graph" size={13} />{t('graph.open')}</button>}
      </dl>
      <div className="rb-top">
        <AssetMap rows={rows} root={root} picked={picked} onPick={setPicked} />
        <div className="rb-charts">
          <Bars title={t('recon.chartPorts')} data={charts.ports} />
          <Bars title={t('recon.chartStatus')} data={charts.status} />
          <Bars title={t('recon.chartTech')} data={charts.tech} />
          {charts.severity.length > 0 && <Bars title={t('recon.chartSeverity')} data={charts.severity} />}
          <Growth assets={assets} />
        </div>
      </div>
      <div className="rb-hosts-head">
        <h3>{picked ? picked : t('recon.byHost', { n: rows.length })}</h3>
        {picked && <button type="button" className="link-btn" onClick={() => setPicked(null)}>{t('recon.allHosts')}</button>}
      </div>
      <ul className="rb-hosts">{shownRows.map((r) => <HostCard key={r.host} r={r} />)}</ul>
      {!picked && rows.length > 24 && <p className="hint">{t('recon.moreHosts', { n: rows.length - 24 })}</p>}
    </div>
  );
}
