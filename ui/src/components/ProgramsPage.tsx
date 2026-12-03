import { useEffect, useLayoutEffect, useMemo, useRef, useState, type CSSProperties, type FormEvent } from 'react';
import { api } from '../api/client';
import type { DisclosedReport, PlatformAccount, ProgramAsset, ProgramDetail, ProgramFacts, ProgramList, ProgramSummary } from '../api/types';
import { ago, isHttp } from '../lib/format';
import { locale, t } from '../lib/i18n';
import { go, paths } from '../lib/routes';
import { Icon, type IconName } from './Icon';
import { Picker, type PickerOption } from './Picker';
import { SkeletonLines } from './Skeleton';
import { Menu, type MenuItem } from './Menu';
import { Locked, usePlan } from '../lib/plan';

function sectionOptions(): PickerOption<string>[] {
  return [
    { value: '', label: t('findings.section.all') },
    { value: 'web', label: t('findings.section.web'), hint: t('findings.section.webHint') },
    { value: 'network', label: t('findings.section.network'), hint: t('findings.section.networkHint') },
    { value: 'os', label: t('findings.section.os'), hint: t('findings.section.osHint') },
    { value: 'code', label: t('findings.section.code'), hint: t('findings.section.codeHint') },
  ];
}

function money(p: ProgramSummary): string {
  if (!p.offers_bounties) return t('findings.noBounty');
  // Bugcrowd pays in US dollars; elsewhere show the currency only when it's given.
  const c = p.currency ? p.currency.toUpperCase() + ' ' : p.platform === 'bugcrowd' || p.platform === 'immunefi' ? '$' : '';
  const f = (n: number) => c + n.toLocaleString(locale());
  if (p.min_bounty && p.max_bounty) return `${f(p.min_bounty)} – ${f(p.max_bounty)}`;
  if (p.max_bounty) return t('findings.upTo', { amount: f(p.max_bounty) });
  return t('findings.bounties');
}

function sectionLabel(s: string): string {
  switch (s) {
    case 'web': return t('findings.section.web');
    case 'network': return t('findings.section.network');
    case 'os': return t('findings.section.os');
    case 'code': return t('findings.sectionShort.code');
    default: return s;
  }
}

/** A platform's own words for an industry ("retail", "Tech - Other"), capitalised. */
const industry = (s: string | null | undefined) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : '');

/** Hours as the largest whole unit that reads well, in the page's language. */
function duration(hours: number): string {
  const [n, unit] = hours < 48 ? [hours, 'hour'] : hours < 24 * 21 ? [Math.round(hours / 24), 'day'] : [Math.round(hours / 168), 'week'];
  try { return new Intl.NumberFormat(locale(), { style: 'unit', unit, unitDisplay: 'long' }).format(n); } catch { return `${n} ${unit}s`; }
}

const KINDS: Record<string, { icon: IconName; key: string }> = {
  url: { icon: 'globe', key: 'findings.kind.url' },
  wildcard: { icon: 'globe', key: 'findings.kind.wildcard' },
  api: { icon: 'code', key: 'findings.kind.api' },
  host: { icon: 'server', key: 'findings.kind.host' },
  ip: { icon: 'server', key: 'findings.kind.ip' },
  cidr: { icon: 'server', key: 'findings.kind.cidr' },
  android: { icon: 'phone', key: 'findings.kind.android' },
  ios: { icon: 'phone', key: 'findings.kind.ios' },
  source_code: { icon: 'code', key: 'findings.kind.source_code' },
  smart_contract: { icon: 'doc', key: 'findings.kind.smart_contract' },
  executable: { icon: 'terminal', key: 'findings.kind.executable' },
  hardware: { icon: 'chip', key: 'findings.kind.hardware' },
  ai_model: { icon: 'agent', key: 'findings.kind.ai_model' },
  other: { icon: 'file', key: 'findings.kind.other' },
};
const kindLabel = (a: ProgramAsset) => (KINDS[a.kind] ? t(KINDS[a.kind].key as Parameters<typeof t>[0]) : a.kind_label);
const kindIcon = (kind: string): IconName => KINDS[kind]?.icon ?? 'file';

/** A project name from a program: lowercase, safe, short. */
function projectName(p: ProgramSummary): string {
  return `${p.platform === 'hackerone' ? 'h1' : p.platform}-${p.handle}`.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48);
}

function protectedLabel(k: string | undefined | null): string | undefined {
  switch (k) {
    case 'health': return t('findings.protected.health');
    case 'education': return t('findings.protected.education');
    case 'government': return t('findings.protected.government');
    default: return undefined;
  }
}

// ── logos ────────────────────────────────────────────────────────────────────

/** Each logo is fetched once per page load (the request needs the access token, so no <img src>). */
const logoCache = new Map<string, Promise<string | null>>();
function logoUrl(platform: string, handle: string): Promise<string | null> {
  const k = platform + '/' + handle;
  let p = logoCache.get(k);
  if (!p) {
    p = api.programLogo(platform, handle).then((b) => URL.createObjectURL(b), () => null);
    logoCache.set(k, p);
  }
  return p;
}

function initials(name: string): string {
  const words = name.replace(/[^\p{L}\p{N} ]+/gu, ' ').split(/\s+/).filter(Boolean);
  return words.slice(0, 2).map((w) => Array.from(w)[0]).join('').toUpperCase() || '?';
}

function hue(name: string): number {
  let h = 0;
  for (const c of name) h = (h * 31 + c.codePointAt(0)!) % 360;
  return h;
}

/** The program's logo when its platform has one; its initials otherwise. Loads when it scrolls into view. */
function ProgramLogo({ p, size = 40 }: { p: ProgramSummary; size?: number }) {
  const [src, setSrc] = useState<string | null>(null);
  const box = useRef<HTMLSpanElement>(null);
  useEffect(() => {
    setSrc(null);
    if (!p.logo || !box.current) return;
    let live = true;
    const load = () => logoUrl(p.platform, p.handle).then((u) => { if (live) setSrc(u); });
    if (typeof IntersectionObserver === 'undefined') { load(); return () => { live = false; }; }
    const io = new IntersectionObserver((e) => { if (e.some((x) => x.isIntersecting)) { io.disconnect(); load(); } }, { rootMargin: '300px' });
    io.observe(box.current);
    return () => { live = false; io.disconnect(); };
  }, [p.platform, p.handle, p.logo]);
  const style = { width: size, height: size, '--h': hue(p.name), fontSize: Math.round(size * 0.36), ...(src && p.logo_bg ? { background: p.logo_bg } : {}) } as CSSProperties;
  return (
    <span ref={box} className={'pg-logo' + (src ? '' : ' mono')} style={style} aria-hidden="true">
      {src ? <img src={src} alt="" onError={() => setSrc(null)} /> : initials(p.name)}
    </span>
  );
}

// ── HackerOne account ───────────────────────────────────────────────────────

/** Connect HackerOne for private programs. */
function Accounts({ onChanged }: { onChanged: () => void }) {
  const { locked } = usePlan();
  const [accounts, setAccounts] = useState<PlatformAccount[] | null>(null);
  const [enabled, setEnabled] = useState(true);
  const [open, setOpen] = useState(false);
  const [user, setUser] = useState('');
  const [token, setToken] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  useEffect(() => { api.platformAccounts().then((r) => { setEnabled(r.enabled); setAccounts(r.accounts); }, () => setAccounts([])); }, []);
  const h1 = accounts?.find((a) => a.platform === 'hackerone');

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      const a = await api.addPlatformAccount({ platform: 'hackerone', username: user.trim(), token: token.trim() });
      setAccounts((l) => [...(l ?? []).filter((x) => x.platform !== 'hackerone'), a]);
      setToken('');
      setOpen(false);
      onChanged();
    } catch (err) { setError((err as Error).message); } finally { setBusy(false); }
  };
  const remove = async () => {
    if (!h1) return;
    try { await api.deletePlatformAccount(h1.id); setAccounts((l) => (l ?? []).filter((x) => x.id !== h1.id)); onChanged(); }
    catch (err) { setError((err as Error).message); }
  };

  if (!enabled || accounts === null || locked) return null;
  return (
    <div className="pg-accounts">
      {h1 ? (
        <span className="hint"><Icon name="ok" size={13} />{t('findings.h1ConnectedAs')} <b>{h1.username}</b>{t('findings.h1ConnectedTail')}
          <button type="button" className="link-btn" onClick={remove}>{t('findings.disconnect')}</button></span>
      ) : !open ? (
        <button type="button" className="link-btn" onClick={() => setOpen(true)}>{t('findings.h1Connect')}</button>
      ) : (
        <form className="acct-form" onSubmit={save} autoComplete="off">
          <h4>{t('findings.h1ConnectTitle')}</h4>
          <div className="acct-grid">
            <label className="field"><span>{t('findings.h1User')}</span>
              <input value={user} onChange={(e) => setUser(e.target.value)} required spellCheck={false} /></label>
            <label className="field"><span>{t('findings.apiToken')} <a className="link-btn mk-get" href="https://hackerone.com/settings/api_token/edit" target="_blank" rel="noreferrer">{t('findings.createOne')}</a></span>
              <input value={token} onChange={(e) => setToken(e.target.value)} type="password" autoComplete="new-password" required /></label>
          </div>
          <p className="hint">{t('findings.tokenNote')}</p>
          {error && <div className="notice" role="alert">{error}</div>}
          <div className="acct-actions">
            <button type="button" className="btn outline small" onClick={() => setOpen(false)} disabled={busy}>{t('findings.cancel')}</button>
            <button type="submit" className="btn small" disabled={busy}>{busy ? t('findings.checking') : t('findings.connect')}</button>
          </div>
        </form>
      )}
      {error && !open && <div className="notice" role="alert">{error}</div>}
    </div>
  );
}

// ── one program ─────────────────────────────────────────────────────────────

/** The figures and flags a platform reports, as tiles and chips. */
function Facts({ s, f }: { s: ProgramSummary; f: ProgramFacts | undefined }) {
  const tiles: [string, string][] = [[t('findings.pg.bounty'), money(s)], [t('findings.inScope'), String(s.in_scope)]];
  if (s.out_of_scope) tiles.push([t('findings.outOfScope'), String(s.out_of_scope)]);
  if (f?.response_efficiency != null) tiles.push([t('findings.pg.efficiency'), `${f.response_efficiency}%`]);
  if (f?.first_response_hours != null) tiles.push([t('findings.pg.firstResponse'), duration(f.first_response_hours)]);
  if (f?.bounty_hours != null) tiles.push([t('findings.pg.timeToBounty'), duration(f.bounty_hours)]);
  if (f?.resolution_hours != null) tiles.push([t('findings.pg.timeToFix'), duration(f.resolution_hours)]);
  if (f?.safe_harbor) tiles.push([t('findings.pg.safeHarbor'), f.safe_harbor === 'full' ? t('findings.pg.harborFull') : f.safe_harbor === 'partial' ? t('findings.pg.harborPartial') : f.safe_harbor]);
  const chips: string[] = [];
  if (f?.managed) chips.push(t('findings.pg.managed', { platform: s.platform_name }));
  if (f?.disclosure === true) chips.push(t('findings.pg.disclosureYes'));
  if (f?.disclosure === false) chips.push(t('findings.pg.disclosureNo'));
  if (f?.swag) chips.push(t('findings.pg.swag'));
  if (f?.requires_2fa) chips.push(t('findings.pg.twoFactor'));
  if (f?.requires_terms) chips.push(t('findings.pg.terms'));
  if (f?.kyc) chips.push(t('findings.pg.kyc'));
  return (
    <>
      <dl className="pg-facts">
        {tiles.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}
      </dl>
      {chips.length > 0 && <div className="pg-chips">{chips.map((c) => <span key={c} className="pg-tag">{c}</span>)}</div>}
    </>
  );
}

function Copy({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <button type="button" className="icon-btn xs" title={done ? t('findings.pg.copied') : t('findings.pg.copy')} aria-label={t('findings.pg.copy')}
            onClick={() => { navigator.clipboard?.writeText(text).then(() => { setDone(true); setTimeout(() => setDone(false), 1200); }, () => {}); }}>
      <Icon name={done ? 'ok' : 'copy'} size={13} />
    </button>
  );
}

function AssetCard({ a, picked, onPick }: { a: ProgramAsset; picked?: boolean; onPick?: () => void }) {
  return (
    <li className={'pg-asset' + (a.in_scope ? '' : ' out') + (onPick ? (picked ? ' picked' : ' unpicked') : '')}>
      <div className="pg-asset-top">
        {onPick && <input type="checkbox" className="pg-pick" checked={!!picked} onChange={onPick} aria-label={t('findings.pg.chooseAsset') + ': ' + a.identifier} />}
        <span className="pg-kind"><Icon name={kindIcon(a.kind)} size={13} />{kindLabel(a)}</span>
        <span className="pg-asset-tags">
          {a.tier && <span className="pg-tag">{a.tier}</span>}
          {a.max_severity && <span className="pg-tag">{t('findings.upToSeverity', { severity: a.max_severity })}</span>}
          {a.in_scope && a.bounty === false && <span className="pg-tag">{t('findings.noBountyShort')}</span>}
          {a.protected && <span className="pg-tag protected">{protectedLabel(a.protected) ?? t('findings.protectedTag')}</span>}
        </span>
      </div>
      <div className="pg-asset-id"><span className="mono">{a.identifier}</span><Copy text={a.identifier} /></div>
      {a.instruction && <details className="pg-asset-note"><summary>{t('findings.notes')}</summary><p>{a.instruction}</p></details>}
    </li>
  );
}

const PAGE = 60;

/** Reports the platform has made public: known already, shown so the person
 * knows. Sessions only check new findings against them. */
function Disclosed({ platform, handle, q }: { platform: string; handle: string; q: string }) {
  const [list, setList] = useState<DisclosedReport[] | null>(null);
  const [error, setError] = useState('');
  useEffect(() => { api.programDisclosed(platform, handle).then((r) => setList(r.reports), (e) => setError((e as Error).message)); }, [platform, handle]);
  const words = q.toLowerCase().split(/\s+/).filter(Boolean);
  const shown = (list ?? []).filter((d) => words.every((w) => (d.title + ' ' + (d.weakness ?? '') + ' ' + (d.asset ?? '')).toLowerCase().includes(w)));
  if (error) return <div className="notice" role="alert">{error}</div>;
  if (!list) return <SkeletonLines rows={4} label={t('findings.pg.loadingDisclosed')} />;
  return (
    <>
      <p className="hint pg-disclosed-note"><Icon name="info" size={13} />{t('findings.pg.disclosedNote')}</p>
      {list.length === 0 ? <p className="hint pg-empty">{t('findings.pg.disclosedNone')}</p> : shown.length === 0 ? <p className="hint pg-empty">{t('findings.pg.noAssetMatch')}</p> : (
        <ul className="pg-disclosed">
          {shown.map((d) => (
            <li key={d.url}>
              {d.severity && <span className={'sev sev-' + (d.severity === 'none' ? 'info' : d.severity)}>{d.severity}</span>}
              <a href={d.url} target="_blank" rel="noreferrer">{d.title}<Icon name="external" size={12} /></a>
              <small className="hint">{[d.weakness, d.asset, d.disclosed, d.bounty].filter(Boolean).join(' · ')}</small>
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

/** In scope, out of scope and (where the platform publishes them) public
 * reports, as tabs, with a filter by text and by kind. */
function Scope({ assets, reports, chosen, setChosen }: {
  assets: ProgramAsset[]; reports?: { platform: string; handle: string };
  chosen?: Set<string>; setChosen?: (next: Set<string>) => void;
}) {
  const inScope = useMemo(() => assets.filter((a) => a.in_scope), [assets]);
  const outScope = useMemo(() => assets.filter((a) => !a.in_scope), [assets]);
  const [tab, setTab] = useState<'in' | 'out' | 'disclosed'>('in');
  const [q, setQ] = useState('');
  const [kind, setKind] = useState('');
  const [all, setAll] = useState(false);
  const list = tab === 'in' ? inScope : tab === 'out' ? outScope : [];
  useEffect(() => { setKind(''); setAll(false); }, [tab]);

  const kinds = useMemo(() => {
    const m = new Map<string, number>();
    for (const a of list) m.set(a.kind, (m.get(a.kind) ?? 0) + 1);
    return [...m.entries()].sort((x, y) => y[1] - x[1]);
  }, [list]);
  const words = q.toLowerCase().split(/\s+/).filter(Boolean);
  const shown = list.filter((a) => (!kind || a.kind === kind) && words.every((w) => a.identifier.toLowerCase().includes(w) || (a.instruction ?? '').toLowerCase().includes(w)));
  const visible = all ? shown : shown.slice(0, PAGE);

  return (
    <section className="pg-scope" aria-label={t('findings.pg.scope')}>
      <div className="pg-scope-head">
        <div className="pg-tabs" role="tablist">
          <button type="button" role="tab" aria-selected={tab === 'in'} onClick={() => setTab('in')}>
            {t('findings.inScope')}<span className="pg-count-badge">{inScope.length}</span></button>
          <button type="button" role="tab" aria-selected={tab === 'out'} onClick={() => setTab('out')}>
            {t('findings.outOfScope')}<span className="pg-count-badge">{outScope.length}</span></button>
          {reports && (
            <button type="button" role="tab" aria-selected={tab === 'disclosed'} onClick={() => setTab('disclosed')}>{t('findings.pg.disclosed')}</button>
          )}
        </div>
        {(list.length > 8 || tab === 'disclosed') && (
          <label className="pg-search small"><Icon name="search" size={13} />
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder={t('findings.pg.filterAssets')} aria-label={t('findings.pg.filterAssets')} />
          </label>
        )}
      </div>
      {kinds.length > 1 && (
        <div className="filters pg-kinds">
          <button type="button" className="filter" aria-pressed={!kind} onClick={() => setKind('')}>{t('findings.pg.allKinds')} {list.length}</button>
          {kinds.map(([k, n]) => (
            <button key={k} type="button" className="filter" aria-pressed={kind === k} onClick={() => setKind(kind === k ? '' : k)}>
              {KINDS[k] ? t(KINDS[k].key as Parameters<typeof t>[0]) : k} {n}
            </button>
          ))}
        </div>
      )}
      {tab === 'in' && chosen && setChosen && inScope.length > 0 && (
        <div className="pg-choose">
          <span className="pg-choose-n">{t('findings.pg.chosen', { n: chosen.size.toLocaleString(locale()), total: inScope.length.toLocaleString(locale()) })}</span>
          <button type="button" className="link-btn" disabled={chosen.size === inScope.length} onClick={() => setChosen(new Set(inScope.map((a) => a.identifier)))}>{t('findings.pg.chooseAll')}</button>
          <button type="button" className="link-btn" disabled={chosen.size === 0} onClick={() => setChosen(new Set())}>{t('findings.pg.chooseNone')}</button>
          {shown.length < inScope.length && shown.length > 0 && (
            <button type="button" className="link-btn" onClick={() => setChosen(new Set(shown.map((a) => a.identifier)))}>{t('findings.pg.chooseShown', { n: shown.length.toLocaleString(locale()) })}</button>
          )}
          <p className="hint">{t('findings.pg.chooseHint')}</p>
        </div>
      )}
      {tab === 'disclosed' && reports ? <Disclosed platform={reports.platform} handle={reports.handle} q={q} /> : list.length === 0 ? (
        <p className="hint pg-empty">{tab === 'in' ? t('findings.noAssets') : t('findings.pg.outNone')}</p>
      ) : shown.length === 0 ? (
        <p className="hint pg-empty">{t('findings.pg.noAssetMatch')}</p>
      ) : (
        <ul className="pg-assets">{visible.map((a, i) => (
          <AssetCard key={a.kind + a.identifier + i} a={a}
                     picked={tab === 'in' && chosen ? chosen.has(a.identifier) : undefined}
                     onPick={tab === 'in' && chosen && setChosen ? () => {
                       const next = new Set(chosen);
                       if (next.has(a.identifier)) next.delete(a.identifier); else next.add(a.identifier);
                       setChosen(next);
                     } : undefined} />
        ))}</ul>
      )}
      {!all && shown.length > PAGE && (
        <button type="button" className="btn outline small" onClick={() => setAll(true)}>{t('findings.pg.showAll', { n: shown.length.toLocaleString(locale()) })}</button>
      )}
    </section>
  );
}

function About({ text }: { text: string }) {
  const [more, setMore] = useState(false);
  const long = text.length > 280;
  return (
    <div className="pg-about-full">
      <p className={long && !more ? 'clamp' : undefined}>{text}</p>
      {long && <button type="button" className="link-btn" onClick={() => setMore((v) => !v)}>{more ? t('findings.pg.less') : t('findings.pg.more')}</button>}
    </div>
  );
}

/** One program on its own page: who runs it, how it runs, its whole scope, and a session from it. */
function ProgramView({ platform, handle, hint, onBack, onOpenProject }: {
  platform: string; handle: string; hint: ProgramSummary | null; onBack: () => void; onOpenProject: (name: string) => void;
}) {
  const [d, setD] = useState<ProgramDetail | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [read, setRead] = useState(false);
  const [chosen, setChosen] = useState<Set<string>>(new Set());

  useEffect(() => {
    setD(null);
    setError('');
    setRead(false);
    api.program(platform, handle).then((x) => {
      setD(x);
      // Nothing ticked to begin with: the person picks what to work on
      // ("Choose all" is one click away).
      setChosen(new Set());
    }, (e) => setError((e as Error).message));
  }, [platform, handle]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const el = e.target as HTMLElement | null;
      if (e.key === 'Escape' && !el?.closest('input, textarea, select, [role="dialog"]')) onBack();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onBack]);

  const s = d?.summary ?? hint;
  const inScope = d ? new Set(d.assets.filter((a) => a.in_scope).map((a) => a.identifier)).size : 0;
  const start = async () => {
    if (!d) return;
    setBusy(true);
    setError('');
    try {
      // The server fills the project's brief from the program itself (only
      // its own in-scope assets, narrowed to the chosen ones), and reopens
      // the project when it exists (keeping its instructions).
      const assets = chosen.size < inScope ? [...chosen] : undefined;
      const project = await api.createProject(projectName(d.summary), { program: { platform: d.summary.platform, handle: d.summary.handle, assets }, reuse: true });
      onOpenProject(project.name);
    } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  };

  const about = d?.profile?.about ?? s?.about ?? '';
  const website = d?.profile?.website;
  const sub = s ? [d?.profile?.company ?? s.company, s.platform_name, industry(d?.profile?.industry ?? s.industry), s.private ? t('findings.private') : '']
    .filter((x, i, arr) => x && arr.indexOf(x) === i) : [];

  return (
    <div className="pg-view">
      <button type="button" className="link-btn pg-back" onClick={onBack}><Icon name="back" size={14} />{t('findings.pg.back')}</button>
      {s ? (
        <header className="pg-hero">
          <ProgramLogo p={s} size={64} />
          <div className="pg-hero-text">
            <h1>{s.name}</h1>
            <p className="hint">{sub.join(' · ')}</p>
            <div className="pg-links">
              <a className="link-btn" href={s.url} target="_blank" rel="noreferrer"><Icon name="external" size={13} />{t('findings.pg.programPage')}</a>
              {website && <a className="link-btn" href={website} target="_blank" rel="noreferrer"><Icon name="globe" size={13} />{t('findings.pg.website')}</a>}
            </div>
          </div>
        </header>
      ) : !error && <SkeletonLines rows={2} label={t('findings.loadingProgram')} />}
      {error && <div className="notice" role="alert">{error}</div>}
      {about && <About text={about} />}
      {s && <Facts s={s} f={d?.facts} />}
      {s?.protected && (
        <div className="notice" role="note">
          {t('findings.protectedScope', { kind: protectedLabel(s.protected)?.toLowerCase() ?? t('findings.aProtectedSite') })}{' '}
          {t('findings.protectedAsk')} <a href="mailto:support@cyberneurova.com">support@cyberneurova.com</a>{t('findings.protectedPaste')}
        </div>
      )}
      {!d && !error && <SkeletonLines rows={6} label={t('findings.loadingProgram')} />}
      {d && d.rules && d.rules.length > 0 && d.summary.platform !== 'disclose' && (
        <details className="pg-rules">
          <summary>{t('findings.pg.rules')} <span className="pg-count-badge">{d.rules.length}</span></summary>
          <ul>{d.rules.map((r) => <li key={r}>{r}</li>)}</ul>
        </details>
      )}
      {d && inScope === 0 && d.summary.platform === 'disclose' && <div className="notice" role="note">{t('findings.pg.noScopeList')}</div>}
      {d && <Scope assets={d.assets} chosen={chosen} setChosen={setChosen}
                   reports={['hackerone', 'bugcrowd'].includes(d.summary.platform) && !d.summary.private ? { platform: d.summary.platform, handle: d.summary.handle } : undefined} />}
      {d && (
        <Locked note={false}>
          <div className="pg-action">
            <label className="check"><input type="checkbox" checked={read} onChange={(e) => setRead(e.target.checked)} />
              <span>{t('findings.readConfirm')} (<a href={d.summary.url} target="_blank" rel="noreferrer">{t('findings.readRules', { platform: d.summary.platform_name })}</a>)</span></label>
            <button type="button" className="btn small" disabled={!read || busy || (inScope > 0 && chosen.size === 0)} onClick={start}>
              {busy ? t('findings.opening') : inScope === 0 || chosen.size === 0 || chosen.size === inScope ? t('findings.startSession')
                : chosen.size === 1 ? t('findings.pg.startOnOne') : t('findings.pg.startOnOther', { n: chosen.size.toLocaleString(locale()) })}<Icon name="arrow" size={14} />
            </button>
            <p className="hint">{inScope > 0 && chosen.size === 0 ? t('findings.pg.pickOne') : t('findings.startNote')}</p>
          </div>
        </Locked>
      )}
    </div>
  );
}

// ── the list ────────────────────────────────────────────────────────────────

function ProgramCard({ p, onOpen }: { p: ProgramSummary; onOpen: () => void }) {
  const meta = [p.platform_name, industry(p.industry), p.private ? t('findings.private') : ''].filter(Boolean).join(' · ');
  // Right-click: open it here or in a new tab, its page on the platform, or copy the link.
  const [menu, setMenu] = useState<{ x: number; y: number } | null>(null);
  const items: MenuItem[] = [
    { label: t('menu.open'), icon: 'arrow', onSelect: onOpen },
    { label: t('menu.openNewTab'), icon: 'external', onSelect: () => { window.open(location.pathname + paths.program(p.platform, p.handle), '_blank', 'noopener'); } },
    ...(isHttp(p.url) ? [{ label: t('menu.openOnPlatform', { platform: p.platform_name }), icon: 'globe' as const, onSelect: () => { window.open(p.url, '_blank', 'noopener,noreferrer'); } }] : []),
    { label: t('menu.copyLink'), icon: 'copy', separated: true, onSelect: () => { navigator.clipboard?.writeText(location.origin + location.pathname + paths.program(p.platform, p.handle)).catch(() => {}); } },
  ];
  return (
    <>
    {menu && <Menu x={menu.x} y={menu.y} label={p.name} items={items} onClose={() => setMenu(null)} />}
    <a className="pg-card" href={paths.program(p.platform, p.handle)}
       onContextMenu={(e) => { e.preventDefault(); setMenu({ x: e.clientX, y: e.clientY }); }}
       onClick={(e) => { if (e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return; e.preventDefault(); onOpen(); }}>
      <div className="pg-card-top">
        <ProgramLogo p={p} />
        <div className="pg-card-title">
          <b title={p.name}>{p.name}</b>
          <span className="hint">{meta}</span>
        </div>
      </div>
      {p.about ? <p className="pg-card-about">{p.about}</p> : <p className="pg-card-about muted">{p.company ?? ''}</p>}
      <div className="pg-tags">
        {p.sections.map((s) => <span key={s} className="pg-tag">{sectionLabel(s)}</span>)}
        {p.web3 && <span className="pg-tag web3">{t('findings.web3')}</span>}
        {p.protected && <span className="pg-tag protected" title={t('findings.needsApprovalHint')}>{t('findings.needsApproval')}</span>}
      </div>
      <div className="pg-card-foot">
        <span className="hint">{t('findings.inScopeN', { n: p.in_scope })}</span>
        <span className={'pg-money' + (p.offers_bounties ? '' : ' muted')}>{money(p)}</span>
      </div>
    </a>
    </>
  );
}

/** Where the list was scrolled to when a program was opened. */
let listScroll = 0;

const STEP = 48;
const newSeed = () => Math.floor(Math.random() * 2 ** 31);

function sortOptions(): PickerOption<string>[] {
  return [
    { value: 'shuffle', label: t('findings.sort.shuffle') },
    { value: 'bounty', label: t('findings.sort.bounty') },
    { value: 'name', label: t('findings.sort.name') },
  ];
}

/** Bug bounty programs from HackerOne, Bugcrowd, Intigriti and YesWeHack. */
export function ProgramsPage({ open, onOpenProject }: { open: { platform: string; handle: string } | null; onOpenProject: (name: string) => void }) {
  const [list, setList] = useState<ProgramList | null>(null);
  const [error, setError] = useState('');
  const [q, setQ] = useState('');
  const [platform, setPlatform] = useState('');
  const [section, setSection] = useState('');
  const [bounty, setBounty] = useState(false);
  const [web3, setWeb3] = useState(false);
  const [sort, setSort] = useState('shuffle');
  // A new order each time the page opens; the same one while paging and
  // coming back from a program.
  const [seed, setSeed] = useState(newSeed);
  const [tick, setTick] = useState(0);
  const [loadingMore, setLoadingMore] = useState(false);
  const fromList = useRef(false);
  const more = useRef<HTMLDivElement>(null);
  const filters = { q, platform, section, bounty, web3, sort, seed };

  useEffect(() => {
    const timer = setTimeout(() => {
      api.programs({ ...filters, limit: STEP }).then((r) => { setList(r); setError(''); }, (e) => setError((e as Error).message));
    }, 200);
    return () => clearTimeout(timer);
  }, [q, platform, section, bounty, web3, sort, seed, tick]); // eslint-disable-line react-hooks/exhaustive-deps

  const loadMore = () => {
    if (!list || loadingMore || list.programs.length >= list.total) return;
    setLoadingMore(true);
    const asked = filters;
    api.programs({ ...asked, offset: list.programs.length, limit: STEP }).then((r) => {
      setList((cur) => {
        // Drop a page that arrives after the filters changed.
        if (!cur || cur !== list) return cur;
        const seen = new Set(cur.programs.map((p) => p.platform + '/' + p.handle));
        return { ...r, programs: [...cur.programs, ...r.programs.filter((p) => !seen.has(p.platform + '/' + p.handle))] };
      });
    }, (e) => setError((e as Error).message)).finally(() => setLoadingMore(false));
  };

  // The next page loads as the end of the list comes into view.
  useEffect(() => {
    const el = more.current;
    if (!el || typeof IntersectionObserver === 'undefined' || open) return;
    const io = new IntersectionObserver((e) => { if (e.some((x) => x.isIntersecting)) loadMore(); }, { rootMargin: '600px' });
    io.observe(el);
    return () => io.disconnect();
  }); // eslint-disable-line react-hooks/exhaustive-deps

  // While the first download runs, look again shortly.
  useEffect(() => {
    if (!list?.refreshing || list.total > 0) return;
    const timer = setTimeout(() => setTick((n) => n + 1), 3000);
    return () => clearTimeout(timer);
  }, [list]);

  // A program opens at the top; the list comes back where it was.
  useLayoutEffect(() => {
    window.scrollTo(0, open ? 0 : listScroll);
  }, [open?.platform, open?.handle]); // eslint-disable-line react-hooks/exhaustive-deps

  const platforms: PickerOption<string>[] = useMemo(
    () => [{ value: '', label: t('findings.allPlatforms') }, ...(list?.platforms ?? []).map((p) => ({ value: p.id, label: p.name }))],
    [list?.platforms],
  );

  const openProgram = (p: ProgramSummary) => {
    listScroll = window.scrollY;
    fromList.current = true;
    go(paths.program(p.platform, p.handle));
  };
  const back = () => {
    if (fromList.current) { fromList.current = false; window.history.back(); } else go(paths.programs());
  };

  if (open) {
    const hint = list?.programs.find((p) => p.platform === open.platform && p.handle === open.handle) ?? null;
    return (
      <div className="narrow wide pg-page">
        <ProgramView key={open.platform + '/' + open.handle} platform={open.platform} handle={open.handle} hint={hint} onBack={back} onOpenProject={onOpenProject} />
      </div>
    );
  }

  return (
    <div className="narrow wide pg-page">
      <header className="proj-head">
        <span className="mode-ic big"><Icon name="globe" size={20} /></span>
        <div>
          <h1>{t('findings.programsTitle')}</h1>
          <p className="hint">{t('findings.programsLede')}</p>
        </div>
      </header>
      <Accounts onChanged={() => setTick((n) => n + 1)} />
      <div className="pg-filters">
        <label className="pg-search"><Icon name="search" size={14} />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder={t('findings.searchPh')} aria-label={t('findings.searchLabel')} />
        </label>
        <Picker name={t('findings.platform')} value={platform} options={platforms} onChange={setPlatform} />
        <Picker name={t('findings.sectionName')} value={section} options={sectionOptions()} onChange={setSection} />
        <Picker name={t('findings.sortName')} value={sort} options={sortOptions()} onChange={setSort} />
        {sort === 'shuffle' && (
          <button type="button" className="icon-btn" title={t('findings.reshuffle')} aria-label={t('findings.reshuffle')} onClick={() => { setSeed(newSeed()); window.scrollTo(0, 0); }}>
            <Icon name="refresh" size={15} />
          </button>
        )}
        <button type="button" className="filter" aria-pressed={bounty} onClick={() => setBounty((v) => !v)}>{t('findings.paysBounties')}</button>
        <button type="button" className="filter" aria-pressed={web3} onClick={() => setWeb3((v) => !v)}>{t('findings.smartContracts')}</button>
      </div>
      {error && <div className="notice" role="alert">{error}</div>}
      {list?.private_error && <div className="notice">{t('findings.h1Error', { error: list.private_error })}</div>}
      {list === null && !error && <SkeletonLines rows={8} label={t('findings.fetching')} />}
      {list && list.total === 0 && (
        <div className="card empty">{list.refreshing ? <><strong>{t('findings.fetching')}</strong>{t('findings.fetchingHint')}</>
          : list.error ? <><strong>{t('findings.fetchFailed')}</strong>{list.error}</> : <><strong>{t('findings.noMatch')}</strong>{t('findings.noMatchHint')}</>}</div>
      )}
      {list && list.total > 0 && (
        <>
          <p className="hint pg-count">{list.total === 1 ? t('findings.countOne', { n: list.total.toLocaleString(locale()) }) : t('findings.countOther', { n: list.total.toLocaleString(locale()) })}{list.fetched_at ? ` · ${t('findings.updated', { ago: ago(list.fetched_at) })}` : ''}</p>
          {!!list.self_run && (
            <p className="hint pg-self-run">
              {t('findings.selfRun', { n: list.self_run.toLocaleString(locale()) })}{' '}
              <button type="button" className="link-btn" onClick={() => setPlatform('disclose')}>{t('findings.selfRunShow')}</button>
            </p>
          )}
          <div className="pg-grid">
            {list.programs.map((p) => <ProgramCard key={p.platform + '/' + p.handle} p={p} onOpen={() => openProgram(p)} />)}
          </div>
          {list.total > list.programs.length && (
            <div ref={more} className="pg-more-wrap">
              <button type="button" className="btn outline small pg-more" onClick={loadMore} disabled={loadingMore}>
                {loadingMore ? t('findings.loadingMore') : t('findings.showMore')}
              </button>
            </div>
          )}
        </>
      )}

    </div>
  );
}
