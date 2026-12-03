import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { api } from '../api/client';
import type { CompanyMembers } from '../api/types';
import { t } from '../lib/i18n';
import { usePlan } from '../lib/plan';
import { initials } from './Account';
import { CompanyForm } from './Onboarding';
import { SkeletonLines } from './Skeleton';

const ROLE = { owner: 'team.owner', admin: 'team.admin', member: 'team.member' } as const;

/** Settings → Team: the company, its people and invites; or turning a personal account into a company. */
export function TeamTab() {
  const { account, refresh } = usePlan();
  const company = account?.company ?? null;
  const [list, setList] = useState<CompanyMembers | null>(null);
  const [error, setError] = useState('');
  const [email, setEmail] = useState('');
  const [role, setRole] = useState<'member' | 'admin'>('member');
  const [busy, setBusy] = useState('');
  const [saved, setSaved] = useState(false);
  const [setup, setSetup] = useState(false);
  const [sent, setSent] = useState<{ ok: boolean; text: string } | null>(null);

  const load = useCallback(() => api.members().then(setList, (e) => setError((e as Error).message)), []);
  useEffect(() => { if (company?.kind === 'company') load(); }, [company?.kind, load]);

  const act = async (key: string, fn: () => Promise<unknown>) => {
    setBusy(key);
    setError('');
    try { await fn(); await load(); } catch (e) { setError((e as Error).message); } finally { setBusy(''); }
  };

  const send = async (to: string, r: 'member' | 'admin') => {
    const res = await api.invite(to, r);
    setSent(res.emailed ? { ok: true, text: t('team.emailed', { email: to }) } : { ok: false, text: t('team.notEmailed', { why: res.email_error ?? '' }) });
  };

  const invite = (e: FormEvent) => {
    e.preventDefault();
    if (!email.trim()) return;
    act('invite', async () => { await send(email.trim(), role); setEmail(''); });
  };

  if (!account) return <div className="set-section"><h3>{t('team.title')}</h3><SkeletonLines rows={3} label={t('common.loading')} /></div>;

  if (company?.kind !== 'company') {
    return (
      <div className="set-section">
        <h3>{t('team.title')}</h3>
        {!setup ? (
          <div className="acct-form">
            <strong>{t('team.personal')}</strong>
            <p className="hint">{t('team.personalHint')}</p>
            <div><button type="button" className="btn small" onClick={() => setSetup(true)}>{t('team.makeCompany')}</button></div>
          </div>
        ) : (
          <CompanyForm country={account.country} submitLabel={t('ob.create')} busyLabel={t('ob.creating')}
                       onBack={() => setSetup(false)}
                       onSubmit={async (c) => { await api.onboard('company', c); refresh(); }} />
        )}
      </div>
    );
  }

  const manage = !!list?.can_manage;
  return (
    <div className="set-section">
      <h3>{t('team.company')}</h3>
      {error && <div className="notice" role="alert">{error}</div>}
      {sent && <div className={'notice' + (sent.ok ? ' ok-note' : '')} role="status">{sent.text}</div>}
      {manage ? (
        <details className="co-details">
          <summary><b>{company.name}</b><span className="hint">{t('team.details')}</span></summary>
          <CompanyForm initial={company} country={company.country} submitLabel={saved ? t('team.saved') : t('team.save')} busyLabel={t('ob.creating')}
                       onSubmit={async (c) => { await api.updateCompany(c); setSaved(true); refresh(); setTimeout(() => setSaved(false), 2000); }} />
        </details>
      ) : (
        <div className="acct-card"><span className="avatar lg">{initials(company.name, null)}</span>
          <div className="acct-main"><b>{company.name}</b><span className="hint">{t('team.memberNote')}</span></div></div>
      )}

      <h3>{t('team.people')}</h3>
      {!list && <SkeletonLines rows={3} label={t('common.loading')} />}
      {list && (
        <ul className="slot-list">
          {list.members.map((m) => (
            <li key={m.user_id} className="slot-row">
              <span className="avatar">{initials(m.name, m.email)}</span>
              <div className="slot-main">
                <b>{m.name || m.email || m.user_id.slice(0, 8)}{m.you && <span className="hint"> · {t('team.you')}</span>}</b>
                <span className="hint">{m.email}</span>
              </div>
              <span className="plan-badge">{t(ROLE[m.role as keyof typeof ROLE] ?? 'team.member')}</span>
              {m.role !== 'owner' && (m.you || (manage && (list.role === 'owner' || m.role === 'member'))) && (
                <button type="button" className="btn small outline danger" disabled={!!busy}
                        onClick={() => act('rm' + m.user_id, async () => { await api.removeMember(m.user_id); if (m.you) refresh(); })}>
                  {m.you ? t('team.leave') : t('team.remove')}
                </button>
              )}
            </li>
          ))}
        </ul>
      )}

      {manage && (
        <>
          {list && list.invites.length > 0 && (
            <>
              <p className="sec-label">{t('team.pending')}</p>
              <ul className="slot-list">
                {list.invites.map((i) => (
                  <li key={i.id} className="slot-row">
                    <span className="avatar">{initials(null, i.email)}</span>
                    <div className="slot-main"><b>{i.email}</b><span className="hint">{t(ROLE[i.role as keyof typeof ROLE] ?? 'team.member')}</span></div>
                    <button type="button" className="btn small outline" disabled={!!busy}
                            onClick={() => act('rs' + i.id, () => send(i.email, i.role === 'admin' ? 'admin' : 'member'))}>{t('team.resend')}</button>
                    <button type="button" className="btn small outline" disabled={!!busy}
                            onClick={() => act('rv' + i.id, () => api.revokeInvite(i.id))}>{t('team.cancelInvite')}</button>
                  </li>
                ))}
              </ul>
            </>
          )}
          <form className="card slot-form" onSubmit={invite}>
            <strong>{t('team.invite')}</strong>
            <div className="invite-row">
              <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder={t('team.email')}
                     aria-label={t('team.email')} autoComplete="off" required disabled={busy === 'invite'} />
              <select value={role} onChange={(e) => setRole(e.target.value as 'member' | 'admin')} aria-label={t('team.member')}>
                <option value="member">{t('team.member')}</option>
                <option value="admin">{t('team.admin')}</option>
              </select>
              <button type="submit" className="btn small" disabled={!!busy || !email.trim()}>{t('team.send')}</button>
            </div>
            <p className="hint">{t('team.inviteHint')}</p>
          </form>
        </>
      )}
    </div>
  );
}
