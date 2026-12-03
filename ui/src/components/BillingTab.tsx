import { useCallback, useEffect, useState } from 'react';
import { api } from '../api/client';
import type { BillingInfo, PaidSlot } from '../api/types';
import { locale, t } from '../lib/i18n';
import { PRICING_URL, SUPPORT_EMAIL, usePlan } from '../lib/plan';
import type { Dict } from '../i18n/en';
import { Icon } from './Icon';
import { SkeletonLines } from './Skeleton';

const day = (s: number) => new Date(s * 1000).toLocaleDateString(locale());

/** Slots are the testing server (VPS), never model access: models come from a CyberNeurova plan. */
export function VpsNote() {
  return (
    <div className="vps-note" role="note">
      <Icon name="info" size={15} />
      <span>{t('bill.vpsNote')}</span>
      <a className="btn small outline" href={PRICING_URL} target="_blank" rel="noreferrer">{t('bill.buyModels')}</a>
    </div>
  );
}

/** Buy one more slot: the two kinds, each opening the card checkout. */
export function SlotShop({ billing, onError }: { billing: BillingInfo | null; onError: (m: string) => void }) {
  const [busy, setBusy] = useState('');
  const prices = billing?.slot_prices ?? { shared: 30, private: 70, currency: 'USD' };
  const open = !!billing?.can_buy;

  const buy = async (kind: 'shared' | 'private', method: 'card' | 'crypto') => {
    setBusy(`${kind}:${method}`);
    try {
      const r = await api.buySlot(kind, method);
      window.location.href = r.checkout_url;
    } catch (e) {
      onError((e as Error).message);
      setBusy('');
    }
  };

  return (
    <div className="slot-shop">
      <VpsNote />
      {(['shared', 'private'] as const).map((k) => (
        <div key={k} className="slot-offer">
          <div className="slot-offer-head">
            <b>{t(k === 'shared' ? 'bill.shared' : 'bill.private')}</b>
            <span><strong>${prices[k]}</strong>{t('bill.perMonth')}</span>
          </div>
          <small>{t(k === 'shared' ? 'bill.sharedHint' : 'bill.privateHint')}</small>
          {open ? (
            <span className="slot-buy">
              <button type="button" className={'btn small' + (k === 'shared' ? ' outline' : '')} disabled={!!busy} onClick={() => buy(k, 'card')}>
                {busy === `${k}:card` ? t('bill.opening') : t('bill.payCard')}
              </button>
              <button type="button" className="btn small outline" disabled={!!busy} onClick={() => buy(k, 'crypto')} title={t('bill.cryptoHint')}>
                {busy === `${k}:crypto` ? t('bill.opening') : t('bill.payCrypto')}
              </button>
            </span>
          ) : null}
        </div>
      ))}
      {open && <p className="hint slot-shop-note">{t('bill.cryptoHint')}</p>}
      {!open && billing && (
        <p className="hint slot-shop-note">
          {billing.slots_open
            ? t('bill.ownerOnly')
            : <>{t('bill.notOpen')} <a href={`mailto:${SUPPORT_EMAIL}?subject=${encodeURIComponent('CN Security: an extra target slot')}`}>{SUPPORT_EMAIL}</a></>}
        </p>
      )}
    </div>
  );
}

function SlotRow({ s, canCancel, onChanged, onError }: { s: PaidSlot; canCancel: boolean; onChanged: () => void; onError: (m: string) => void }) {
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const when = s.period_end ? (s.cancel_at_end || s.status === 'cancelled' ? t('bill.ends', { date: day(s.period_end) }) : t('bill.renews', { date: day(s.period_end) })) : '';
  const cancel = async () => {
    setBusy(true);
    try { await api.cancelSlot(s.id); setConfirm(false); onChanged(); } catch (e) { onError((e as Error).message); } finally { setBusy(false); }
  };
  const live = s.status === 'active' || s.status === 'past_due';
  const crypto = s.method === 'crypto';
  const renewalDue = crypto && s.status === 'past_due';
  return (
    <li className="slot-row">
      <span className="mode-ic"><Icon name={s.kind === 'private' ? 'shield' : 'globe'} size={16} /></span>
      <div className="slot-main">
        <b>{t(s.kind === 'private' ? 'bill.private' : 'bill.shared')} · ${s.price}{t('bill.perMonth')}{crypto ? ` · ${t('bill.crypto')}` : ''}</b>
        <span className="hint">{when}</span>
      </div>
      <span className={'acct-status ' + (s.status === 'active' ? 'ok' : 'warn')}><span className="dot" />{renewalDue ? t('bill.renewalDue') : t(`bill.status.${s.status}` as keyof Dict)}</span>
      {renewalDue && s.pay_url && (
        <a className="btn small" href={s.pay_url} target="_blank" rel="noreferrer">{t('bill.payNow')}</a>
      )}
      {canCancel && (live || s.status === 'pending') && !s.cancel_at_end && (confirm ? (
        <span className="slot-confirm">
          <span className="hint">{t('bill.cancelConfirm')}</span>
          <button type="button" className="btn small danger" disabled={busy} onClick={cancel}>{t('bill.stop')}</button>
          <button type="button" className="btn small outline" disabled={busy} onClick={() => setConfirm(false)}>{t('bill.keep')}</button>
        </span>
      ) : (
        <button type="button" className="btn small outline" onClick={() => setConfirm(true)}>{t('bill.cancel')}</button>
      ))}
    </li>
  );
}

/** Settings → Billing: the CyberNeurova plan, and paid slots (they stack). */
export function BillingTab() {
  const { me, locked, label, account } = usePlan();
  const [b, setB] = useState<BillingInfo | null>(null);
  const [error, setError] = useState('');
  const load = useCallback(() => api.billing().then(setB, (e) => setError((e as Error).message)), []);
  useEffect(() => { load(); }, [load]);
  const slots = b?.slots ?? [];
  const company = account?.company?.kind === 'company';

  return (
    <div className="set-section">
      <h3>{t('set.billing')}</h3>
      {error && <div className="notice" role="alert">{error}</div>}
      {me?.account && (
        <div className="set-row">
          <div className="set-label"><span>{t('bill.cnPlan')}</span>
            <small>{locked ? t('bill.cnPlanLocked') : company ? t('acct.planCompany') : t('bill.cnPlanPaid')}</small></div>
          <div className="set-ctrl">
            <span className={'plan-badge' + (locked ? '' : ' paid')}>{label}</span>
            <a className="btn small outline" href={PRICING_URL} target="_blank" rel="noreferrer">{locked ? t('acct.upgrade') : t('bill.manage')}</a>
          </div>
        </div>
      )}
      <h3>{t('bill.slots')}</h3>
      <p className="hint">{t('bill.slotsHint')}</p>
      {!b && !error && <SkeletonLines rows={2} label={t('common.loading')} />}
      {b && (
        <>
          {slots.length > 0 ? (
            <ul className="slot-list">
              {slots.map((s) => <SlotRow key={s.id} s={s} canCancel={!!b.can_buy} onChanged={load} onError={setError} />)}
            </ul>
          ) : <p className="hint">{t('bill.none')}</p>}
          <SlotShop billing={b} onError={setError} />
        </>
      )}
    </div>
  );
}
