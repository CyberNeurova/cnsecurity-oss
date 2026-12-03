import { useEffect, useMemo, useState } from 'react';
import { api, type SubdomainList } from '../api/client';
import { t } from '../lib/i18n';
import { go, paths } from '../lib/routes';
import { Icon } from './Icon';
import { SkeletonLines } from './Skeleton';

type Found = { resolves: boolean; sources: Set<string> };
type Report = SubdomainList['sources'][number];

/** Short names for where a subdomain came from. */
const SOURCE: Record<string, () => string> = {
  crtsh: () => 'crt.sh', certspotter: () => 'CertSpotter', otx: () => 'AlienVault OTX', hackertarget: () => 'HackerTarget',
  anubis: () => 'Anubis', urlscan: () => 'urlscan.io', wayback: () => 'Wayback Machine',
  zone: () => t('subs.src.zone'), cloudflare: () => t('subs.src.cloudflare'), deep: () => t('subs.src.deep'),
};
const sourceName = (id: string) => (SOURCE[id] ?? (() => id))();
/** The owner's own DNS: the complete list for that zone. */
const OWN = new Set(['zone', 'cloudflare']);
/** What the asset list calls deep discovery's tools. */
const DEEP = new Set(['subfinder', 'dnsx', 'hosts', 'agent']);

/** A domain's subdomains as a checklist: public sources at once, the owner's
 * DNS (Cloudflare or a zone file) for the complete list, and a deep discovery
 * session (wordlist, permutations) for the rest. Nothing is ticked to begin
 * with; the ticked ones are added to the scope. */
export function SubdomainPicker({ domain, already, onAdd, auto = false, project }: {
  domain: string;
  /** Targets in the scope already: shown as added, not offered again. */
  already: string[];
  onAdd: (names: string[]) => void;
  /** Look them up as soon as the domain is known. */
  auto?: boolean;
  /** The project, once it exists: deep discovery runs in it and its asset list is read. */
  project?: string;
}) {
  const [found, setFound] = useState<Map<string, Found> | null>(null);
  const [reports, setReports] = useState<Report[]>([]);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [onlyLive, setOnlyLive] = useState(true);
  const [importing, setImporting] = useState(false);
  const [token, setToken] = useState('');
  const [zone, setZone] = useState('');

  /** Adds a lookup's names to what's there, and its sources to the report. */
  const merge = (r: SubdomainList) => {
    setFound((prev) => {
      const m = new Map(prev ?? []);
      for (const n of r.names) {
        const had = m.get(n.name);
        m.set(n.name, { resolves: n.resolves || !!had?.resolves, sources: new Set([...(had?.sources ?? []), ...n.sources]) });
      }
      return m;
    });
    setReports((prev) => [...prev.filter((p) => !r.sources.some((s) => s.id === p.id)), ...r.sources]);
  };

  const run = async (what: string, job: () => Promise<void>) => {
    setBusy(what);
    setError('');
    try { await job(); } catch (e) { setError((e as Error).message); } finally { setBusy(''); }
  };

  /** Hosts under the domain that deep discovery (or any run) put in the asset list. */
  const fromAssets = async () => {
    if (!project) return;
    const a = await api.assets(project);
    const names = a.assets
      .filter((x) => x.kind === 'host' && (x.host === domain || x.host.endsWith('.' + domain)) && x.sources.some((s) => DEEP.has(s)))
      .map((x) => ({ name: x.host, resolves: false, sources: ['deep'] }));
    if (names.length) merge({ domain, names, sources: [{ id: 'deep', label: '', ok: true, count: names.length }] });
  };

  const look = () => run('look', async () => {
    setPicked(new Set());
    setFound(null);
    setReports([]);
    merge(await api.subdomains(domain));
    await fromAssets().catch(() => undefined);
  });
  useEffect(() => { setFound(null); setReports([]); setError(''); if (auto) look(); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [domain, auto]);

  const fromCloudflare = () => run('cloudflare', async () => {
    merge(await api.subdomainsCloudflare(domain, token.trim()));
    setToken('');
  });
  const fromZone = () => run('zone', async () => { merge(await api.subdomainsZone(domain, zone)); setZone(''); });
  const readFile = (f: File | undefined) => { if (f) f.text().then(setZone, () => undefined); };
  const deep = () => run('deep', async () => {
    if (!project) return;
    const started = await api.discover(project, domain);
    go(paths.session(project, started.session.id));
  });

  const have = useMemo(() => new Set(already.map((a) => a.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/[/:].*$/, ''))), [already]);
  const all = useMemo(() => [...(found ?? new Map<string, Found>()).entries()]
    .map(([name, f]) => ({ name, ...f }))
    .sort((a, b) => (a.name === domain ? -1 : b.name === domain ? 1 : a.name.split('.').length - b.name.split('.').length || a.name.localeCompare(b.name))),
  [found, domain]);
  const offered = all.filter((n) => !have.has(n.name) && (!onlyLive || n.resolves || [...n.sources].some((s) => OWN.has(s) || s === 'deep')));
  const live = all.filter((n) => n.resolves).length;
  const answered = reports.filter((r) => r.ok && !OWN.has(r.id) && r.id !== 'deep').length;
  const asked = reports.filter((r) => !OWN.has(r.id) && r.id !== 'deep').length;
  const own = reports.some((r) => r.ok && OWN.has(r.id));
  const toggle = (n: string) => setPicked((p) => { const x = new Set(p); if (x.has(n)) x.delete(n); else x.add(n); return x; });

  return (
    <section className="subs" aria-label={t('subs.title', { domain })}>
      <div className="subs-head">
        <Icon name="globe" size={14} />
        <b>{t('subs.title', { domain })}</b>
        <span className="spacer" />
        {found && <span className="hint">{t('subs.count', { n: all.length, live })}</span>}
        <button type="button" className="btn outline small" disabled={!!busy} onClick={look}>
          <Icon name={found ? 'refresh' : 'search'} size={13} />{busy === 'look' ? t('subs.looking') : found ? t('subs.again') : t('subs.find')}
        </button>
      </div>
      <p className="hint subs-note">{t('subs.note')}</p>
      {error && <div className="notice" role="alert">{error}</div>}
      {busy === 'look' && <SkeletonLines rows={3} label={t('subs.looking')} />}

      {reports.length > 0 && (
        <div className="subs-sources" aria-label={t('subs.sources')}>
          <span className="hint">{t('subs.coverage', { ok: answered, all: asked })}</span>
          {reports.map((r) => (
            <span key={r.id} className={'chip subs-src' + (r.ok ? '' : ' off') + (OWN.has(r.id) ? ' own' : '')}
                  title={r.ok ? t('subs.srcFound', { n: r.count ?? 0 }) : (r.error ?? '')}>
              <Icon name={r.ok ? 'ok' : 'bad'} size={11} />{sourceName(r.id)}{r.ok ? ` ${r.count ?? 0}` : ''}
            </span>
          ))}
        </div>
      )}
      {found && !own && <p className="hint subs-warn"><Icon name="info" size={12} />{t('subs.partial')}</p>}

      {found && (
        <div className="subs-more">
          <button type="button" className="link-btn" onClick={() => setImporting((x) => !x)} aria-expanded={importing}>
            <Icon name={importing ? 'down' : 'chevron'} size={12} />{t('subs.ownDns')}
          </button>
          {project && (
            <button type="button" className="link-btn" disabled={!!busy} onClick={deep} title={t('subs.deepHint')}>
              <Icon name="search" size={12} />{busy === 'deep' ? t('subs.deepStarting') : t('subs.deep')}
            </button>
          )}
          {project && (
            <button type="button" className="link-btn" disabled={!!busy} onClick={() => run('assets', fromAssets)}>
              <Icon name="refresh" size={12} />{t('subs.deepLoad')}
            </button>
          )}
        </div>
      )}
      {found && importing && (
        <div className="subs-import">
          <div className="subs-import-row">
            <label className="field"><span>{t('subs.cfToken')}</span>
              <input type="password" autoComplete="off" spellCheck={false} value={token} onChange={(e) => setToken(e.target.value)} placeholder={t('subs.cfTokenPh')} /></label>
            <button type="button" className="btn outline small" disabled={!!busy || !token.trim()} onClick={fromCloudflare}>
              {busy === 'cloudflare' ? t('subs.looking') : t('subs.import')}
            </button>
          </div>
          <small className="hint">{t('subs.cfNote')}</small>
          <div className="subs-import-row">
            <label className="field"><span>{t('subs.zone')}</span>
              <textarea rows={3} spellCheck={false} value={zone} onChange={(e) => setZone(e.target.value)} placeholder={t('subs.zonePh')} /></label>
            <div className="subs-import-btns">
              <label className="btn outline small file-btn"><Icon name="file" size={13} />{t('subs.zoneFile')}
                <input type="file" accept=".txt,.zone,.db,.bind,text/plain" hidden onChange={(e) => readFile(e.target.files?.[0])} /></label>
              <button type="button" className="btn outline small" disabled={!!busy || !zone.trim()} onClick={fromZone}>
                {busy === 'zone' ? t('subs.looking') : t('subs.import')}
              </button>
            </div>
          </div>
          <small className="hint">{t('subs.zoneNote')}</small>
        </div>
      )}

      {found && (
        <>
          <div className="subs-tools">
            <label className="check"><input type="checkbox" checked={onlyLive} onChange={(e) => setOnlyLive(e.target.checked)} /><span>{t('subs.onlyLive')}</span></label>
            <span className="spacer" />
            <span className="hint">{t('subs.picked', { n: picked.size })}</span>
            <button type="button" className="link-btn" disabled={offered.length === 0} onClick={() => setPicked(new Set(offered.map((n) => n.name)))}>{t('findings.pg.chooseAll')}</button>
            <button type="button" className="link-btn" disabled={picked.size === 0} onClick={() => setPicked(new Set())}>{t('findings.pg.chooseNone')}</button>
          </div>
          {offered.length === 0 ? <p className="hint">{t('subs.none')}</p> : (
            <ul className="subs-list">
              {offered.map((n) => (
                <li key={n.name}>
                  <label className="check" title={[...n.sources].map(sourceName).join(', ')}>
                    <input type="checkbox" checked={picked.has(n.name)} onChange={() => toggle(n.name)} />
                    <span className="mono">{n.name}</span>
                    {[...n.sources].some((s) => OWN.has(s)) && <small className="subs-tag own">{t('subs.tagDns')}</small>}
                    {n.sources.has('deep') && <small className="subs-tag">{t('subs.tagDeep')}</small>}
                    {!n.resolves && <small className="hint">{t('subs.noDns')}</small>}
                    {n.sources.size > 1 && <small className="hint">×{n.sources.size}</small>}
                  </label>
                </li>
              ))}
            </ul>
          )}
          <div className="subs-foot">
            <button type="button" className="btn small" disabled={picked.size === 0}
                    onClick={() => { onAdd([...picked]); setPicked(new Set()); }}>
              <Icon name="plus" size={13} />{t('subs.add', { n: picked.size })}
            </button>
          </div>
        </>
      )}
    </section>
  );
}
