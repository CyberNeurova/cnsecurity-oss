import { api } from '../api/client';
import { PRICING_URL, usePlan } from '../lib/plan';
import { t } from '../lib/i18n';
import { Icon } from './Icon';
import { SkeletonLines } from './Skeleton';

export const initials = (name: string | null | undefined, email: string | null | undefined) => {
  const src = (name || email || '?').trim();
  const parts = src.split(/[\s@._-]+/).filter(Boolean);
  return ((parts[0]?.[0] ?? '?') + (parts.length > 1 && name ? parts[1][0] : '')).toUpperCase();
};

/** Settings → Account: the CyberNeurova account this app is signed in with. */
export function Account() {
  const { me, locked, label, account } = usePlan();
  const company = account?.company?.kind === 'company';
  const signIn = () => { window.location.href = '/auth/login?next=' + encodeURIComponent('/' + window.location.hash); };
  const signOut = async () => {
    try { await api.signOut(); } catch { /* cleared on the next load either way */ }
    window.location.href = '/?signedout=1';
  };

  return (
    <div className="set-section">
      <h3>{t('set.account')}</h3>
      {!me && <SkeletonLines rows={2} label={t('common.loading')} />}
      {me && !me.signin_enabled && (
        <p className="hint">
          {me.local
            ? t('settings.acctLocal')
            : t('settings.acctNoSignin')}
        </p>
      )}
      {me?.signin_enabled && !me.account && (
        <div className="acct-form">
          <div><button type="button" className="btn small" onClick={signIn}><Icon name="user" size={14} />{t('acct.signIn')}</button></div>
        </div>
      )}
      {me?.account && (
        <>
          <div className="acct-card">
            <span className="avatar lg" aria-hidden="true">{initials(me.account.name, me.account.email)}</span>
            <div className="acct-main">
              <b>{me.account.name || me.account.email}</b>
              {me.account.name && <span className="hint">{me.account.email}</span>}
            </div>
          </div>
          <div className="set-row">
            <div className="set-label"><span>{t('acct.plan')}</span><small>{locked ? t('acct.planLocked') : company ? t('acct.planCompany') : t('acct.planPaid')}</small></div>
            <div className="set-ctrl">
              <span className={'plan-badge' + (locked ? '' : ' paid')}>{label}</span>
              <a className="btn small outline" href={PRICING_URL} target="_blank" rel="noreferrer">{locked ? t('acct.upgrade') : t('acct.changePlan')}</a>
            </div>
          </div>
          {account?.account_type && (
            <div className="set-row">
              <div className="set-label"><span>{t('acct.type')}</span>{company && <small>{account.company?.name}</small>}</div>
              <div className="set-ctrl"><span className="plan-badge">{t(company ? 'acct.company' : 'acct.individual')}</span></div>
            </div>
          )}
          <div className="set-row">
            <div className="set-label"><span>{t('acct.signedInWith')}</span><small>{t('acct.signedInWithHint')}</small></div>
            <div className="set-ctrl"><a className="btn small outline" href="https://chat.cyberneurova.ai" target="_blank" rel="noreferrer">{t('acct.openCN')}</a></div>
          </div>
          <div className="set-row">
            <div className="set-label"><span>{t('acct.logout')}</span><small>{t('acct.logoutHint')}</small></div>
            <div className="set-ctrl"><button type="button" className="btn small outline danger" onClick={signOut}>{t('acct.logout')}</button></div>
          </div>
        </>
      )}
    </div>
  );
}
