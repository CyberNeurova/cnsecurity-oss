import { useEffect, useState, type FormEvent } from 'react';
import { api } from '../api/client';
import { SkeletonLines } from './Skeleton';
import { locale, t } from '../lib/i18n';

type Protected = Awaited<ReturnType<typeof api.protectedSites>>;

/** Settings → Protected sites: why hospitals, schools and government sites are
 *  blocked, the approvals that lift it, and where to paste a new one. */
export function ProtectedTab() {
  const [p, setP] = useState<Protected | null>(null);
  const [error, setError] = useState('');
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [added, setAdded] = useState('');
  const load = () => api.protectedSites().then(setP, (e) => setError((e as Error).message));
  useEffect(() => { load(); }, []);
  const day = (ts: number) => new Date(ts * 1000).toLocaleDateString(locale());

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true); setError(''); setAdded('');
    try {
      const a = await api.addApproval(code.trim());
      setAdded(t('settings.protAdded', { host: a.host, date: day(a.expires) }));
      setCode('');
      await load();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const support = p?.support ?? 'support@cyberneurova.com';
  return (
    <div className="set-section">
      <h3>{t('settings.protTitle')}</h3>
      <p className="hint">
        {t('settings.protLede')}{' '}
        {(() => { const [a, b] = t('settings.protEmail').split('{email}'); return <>{a}<a href={`mailto:${support}`}>{support}</a>{b}</>; })()}{' '}
        {t('settings.protCode')}
      </p>
      {error && <div className="notice" role="alert">{error}</div>}
      {added && <div className="notice ok-note" role="status">{added}</div>}
      {!p && !error && <SkeletonLines rows={2} label={t('settings.protLoading')} />}
      {p && (
        <>
          {p.approvals.length > 0 ? (
            <div className="acct-list">
              {p.approvals.map((a) => (
                <div className="acct-row" key={a.id}>
                  <div className="acct-main">
                    <b>{a.host}</b>
                    <span className="hint">{a.reason}</span>
                  </div>
                  <span className="acct-status ok"><span className="dot" />{t('settings.protUntil', { date: day(a.expires) })}</span>
                  <span className="hint">{a.for === 'you' ? t('settings.protYou') : t('settings.protApp')}</span>
                  <span />
                </div>
              ))}
            </div>
          ) : (
            <p className="hint">{t('settings.protNone')}</p>
          )}
          {p.can_verify ? (
            <form className="acct-form" onSubmit={submit} autoComplete="off">
              <label className="field"><span>{t('settings.protCodeLabel')}</span>
                <textarea value={code} onChange={(e) => setCode(e.target.value)} rows={3} spellCheck={false}
                          placeholder="cnsa1.…" required />
              </label>
              <div><button className="btn small" type="submit" disabled={busy || !code.trim()}>{busy ? t('settings.checking') : t('settings.protAdd')}</button></div>
            </form>
          ) : (
            <p className="hint">{t('settings.protNoVerify')}</p>
          )}
        </>
      )}
    </div>
  );
}
