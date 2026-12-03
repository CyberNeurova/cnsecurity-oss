import { useCallback, useEffect, useState } from 'react';
import { api } from '../api/client';
import type { UpdateInfo } from '../api/types';
import { t } from '../lib/i18n';
import { Icon } from './Icon';

const IDLE_MS = 5 * 60_000;
const BUSY_MS = 700;

/** The app's update state. Asked more often while one is being installed; once
 * a different version answers, the page reloads to become that version's page. */
function useUpdate() {
  const [info, setInfo] = useState<UpdateInfo | null>(null);
  const [problem, setProblem] = useState('');
  const [busy, setBusy] = useState(false);
  const working = !!info && info.phase !== 'idle';

  const take = useCallback((next: UpdateInfo) => {
    setInfo((was) => {
      if (was && next.enabled && was.version !== next.version) window.location.reload();
      return next;
    });
  }, []);

  useEffect(() => {
    // While the app restarts nothing answers: keep what is shown and ask again.
    const ask = () => { api.update().then(take, () => {}); };
    if (!working) ask();
    // The app's own first check comes shortly after it starts.
    const soon = working ? 0 : window.setTimeout(ask, 25_000);
    const timer = window.setInterval(ask, working ? BUSY_MS : IDLE_MS);
    return () => { window.clearInterval(timer); window.clearTimeout(soon); };
  }, [working, take]);

  const act = async (what: () => Promise<UpdateInfo>) => {
    setProblem('');
    setBusy(true);
    try { take(await what()); } catch (e) { setProblem((e as Error).message); }
    setBusy(false);
  };
  return {
    info, busy, working,
    problem: problem || info?.error || '',
    check: () => act(api.checkUpdate),
    install: () => act(api.installUpdate),
  };
}

function progress(i: UpdateInfo): string {
  if (i.phase !== 'downloading') return t('upd.installing');
  return t('upd.downloading', { n: i.total ? Math.min(100, Math.floor((i.got / i.total) * 100)) : 0 });
}

function Actions({ u }: { u: ReturnType<typeof useUpdate> }) {
  const i = u.info;
  if (!i?.available || u.working) return null;
  return (
    <>
      {i.available.notes && <a className="btn small outline" href={i.available.notes} target="_blank" rel="noreferrer">{t('upd.notes')}</a>}
      {i.manual
        ? <a className="btn small" href={i.downloads_page} target="_blank" rel="noreferrer">{t('upd.downloads')}</a>
        : <button type="button" className="btn small" disabled={u.busy} onClick={u.install}>{t('upd.install')}</button>}
    </>
  );
}

const LATER = 'cn.updateLater';
const laterFor = () => { try { return localStorage.getItem(LATER); } catch { return null; } };

/** A newer version, above every page. "Later" hides it until the next version;
 * a security fix stays. */
export function UpdateBanner() {
  const u = useUpdate();
  const [later, setLater] = useState(laterFor);
  const i = u.info;
  if (!i?.enabled || !i.available) return null;
  const { version, mandatory } = i.available;
  if (!u.working && !mandatory && later === version) return null;
  return (
    <div className="lock-banner"><div className="upgrade-note compact lang-note" role="status">
      <Icon name="download" size={15} />
      <span>
        {u.working ? progress(i) : <>{t('upd.available', { v: version })}{mandatory && ' ' + t('upd.important')}</>}
        {!u.working && (u.problem || i.manual) && <><br /><small>{u.problem || i.manual}</small></>}
      </span>
      {!u.working && !mandatory && (
        <button type="button" className="btn small outline" onClick={() => {
          try { localStorage.setItem(LATER, version); } catch { /* this visit only */ }
          setLater(version);
        }}>{t('upd.later')}</button>
      )}
      <Actions u={u} />
    </div></div>
  );
}

/** Settings → General: this version, and looking for a newer one. */
export function UpdateSection() {
  const u = useUpdate();
  const i = u.info;
  if (!i?.enabled) return null;
  const status = u.working ? progress(i)
    : u.problem ? u.problem
    : i.available ? [t('upd.available', { v: i.available.version }), i.available.mandatory && t('upd.important'), i.manual].filter(Boolean).join(' ')
    : i.checked ? t('upd.upToDate') : '';
  return (
    <>
      <h3>{t('upd.title')}</h3>
      <div className="set-row">
        <div className="set-label">
          <span>{t('upd.current', { v: i.version })}</span>
          <small role="status">{status}</small>
        </div>
        <div className="set-ctrl" style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
          {!u.working && <button type="button" className="btn small outline" disabled={u.busy} onClick={u.check}>{u.busy ? t('upd.checking') : t('upd.check')}</button>}
          <Actions u={u} />
        </div>
      </div>
    </>
  );
}
