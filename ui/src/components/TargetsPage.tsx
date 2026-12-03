import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { api } from '../api/client';
import type { BillingInfo, ProjectSession, SlotList } from '../api/types';
import { ago } from '../lib/format';
import { paths } from '../lib/routes';
import { hostOf, testedHosts } from '../lib/targets';
import { locale, t } from '../lib/i18n';
import { PRICING_URL, usePlan } from '../lib/plan';
import { SlotShop } from './BillingTab';
import { Icon } from './Icon';
import { SkeletonLines } from './Skeleton';

/** Target slots: each holds one domain or IP the person (or their company) is authorized to test. */
export function TargetsPage({ all = [] }: { all?: ProjectSession[] }) {
  const { locked, account, me } = usePlan();
  // The local app sells no slots: its targets are the ones its projects tested.
  const local = !!me?.local;
  const [list, setList] = useState<SlotList | null>(null);
  const [billing, setBilling] = useState<BillingInfo | null>(null);
  const [error, setError] = useState('');
  const [target, setTarget] = useState('');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState<string | null>(null);
  const paidReturn = /[?&]paid=1/.test(window.location.hash + window.location.search);

  const load = useCallback(() => {
    // Wait until the server says what it is; the local app has no slots.
    if (!me || local) return Promise.resolve();
    api.billing().then(setBilling, () => {});
    return api.slots().then((l) => { setList(l); setError(''); }, (e) => setError((e as Error).message));
  }, [me, local]);
  useEffect(() => { load(); }, [load]);
  // Back from checkout: the webhook lands within a minute; look again a few times.
  useEffect(() => {
    if (!paidReturn) return;
    const ts = [5_000, 15_000, 40_000].map((ms) => window.setTimeout(load, ms));
    return () => ts.forEach(window.clearTimeout);
  }, [paidReturn, load]);

  const add = async (e: FormEvent) => {
    e.preventDefault();
    if (!target.trim()) return;
    setBusy(true);
    setError('');
    try {
      await api.addSlot(target.trim(), note.trim());
      setTarget('');
      setNote('');
      await load();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const remove = async (id: string) => {
    setBusy(true);
    setError('');
    try {
      await api.removeSlot(id);
      setConfirm(null);
      await load();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const manage = list ? (list.can_manage ?? !locked) : false;
  const full = !!list && list.used >= list.allowed;
  const company = list?.company ? account?.company?.name : null;
  const paid = list?.paid_slots ?? 0;

  return (
    <div className="narrow">
      <p className="eyebrow">{t('tg.eyebrow')}</p>
      <h1>{t('tg.title')}</h1>
      <p className="lede">{local ? t('tg.ledeLocal') : t('tg.lede')}</p>

      {paidReturn && <div className="notice ok-note"><Icon name="ok" size={14} />{t('bill.paid')}</div>}
      {error && !local && <div className="notice" role="alert">{error}</div>}
      {!list && !error && !local && <SkeletonLines rows={3} label={t('tg.loading')} />}

      {list && (
        <>
          <div className="slot-meter" aria-label={t('tg.inUse', { used: list.used, allowed: list.allowed })}>
            <div className="slot-meter-head">
              <b>{list.allowed === 1 ? t('tg.inUseOne', { used: list.used }) : t('tg.inUse', { used: list.used, allowed: list.allowed })}</b>
              {!locked && (
                <span className="hint">
                  {company ? t('tg.companyShared', { company }) : paid > 0 ? t('tg.includedPlus', { n: paid }) : t('tg.included')}
                </span>
              )}
            </div>
            <div className="slot-bar">
              {Array.from({ length: Math.max(list.allowed, 1) }, (_, i) => <i key={i} className={i < list.used ? 'on' : ''} />)}
            </div>
          </div>

          {list.slots.length > 0 && (
            <ul className="slot-list">
              {list.slots.map((s) => (
                <li key={s.id} className="slot-row">
                  <span className="mode-ic"><Icon name="target" size={16} /></span>
                  <div className="slot-main">
                    {hostOf(s.target)
                      ? <a className="mono-t slot-link" href={paths.target(hostOf(s.target)!)}>{s.target}<Icon name="arrow" size={11} /></a>
                      : <b className="mono-t">{s.target}</b>}
                    <span className="hint">
                      {s.note ? s.note + ' · ' : ''}{s.added_at ? t('tg.added', { date: new Date(s.added_at).toLocaleDateString(locale()) }) : ''}
                    </span>
                  </div>
                  {manage && (confirm === s.id ? (
                    <span className="slot-confirm">
                      <span className="hint">{t('tg.deleteConfirm')}</span>
                      <button type="button" className="btn small danger" disabled={busy} onClick={() => remove(s.id)}>{busy ? t('tg.deleting') : t('tg.delete')}</button>
                      <button type="button" className="btn small outline" disabled={busy} onClick={() => setConfirm(null)}>{t('tg.keep')}</button>
                    </span>
                  ) : (
                    <button type="button" className="btn small outline" onClick={() => setConfirm(s.id)}>{t('tg.delete')}</button>
                  ))}
                </li>
              ))}
            </ul>
          )}

          {!locked && !manage && <p className="hint">{t('tg.memberOnly')}</p>}

          {manage && !full && (
            <form className="card slot-form" onSubmit={add}>
              <label>
                <span>{t('tg.target')}</span>
                <input value={target} onChange={(e) => setTarget(e.target.value)} placeholder={t('tg.targetPh')}
                       autoComplete="off" spellCheck={false} inputMode="url" disabled={busy} required dir="ltr" />
              </label>
              <label>
                <span>{t('tg.note')} <small className="hint">{t('tg.optional')}</small></span>
                <input value={note} onChange={(e) => setNote(e.target.value)} placeholder={t('tg.notePh')}
                       maxLength={200} autoComplete="off" disabled={busy} />
              </label>
              <p className="hint">{t('tg.rules')}</p>
              <div><button type="submit" className="btn" disabled={busy || !target.trim()}>{busy ? t('tg.adding') : t('tg.add')}</button></div>
            </form>
          )}

          {!locked && (full || !manage) && (
            <div className="card slot-more">
              {manage && <><strong>{t('tg.full')}</strong><p className="hint">{t('tg.fullHint')}</p></>}
              {!manage && <strong>{t('bill.slots')}</strong>}
              <SlotShop billing={billing} onError={setError} />
            </div>
          )}
          {!locked && manage && !full && (
            <details className="card slot-more slot-more-fold">
              <summary><strong>{t('bill.slots')}</strong><span className="hint">{t('bill.slotsHint')}</span></summary>
              <SlotShop billing={billing} onError={setError} />
            </details>
          )}

          {locked && (
            <div className="card slot-more">
              <strong>{t('tg.noSlots')}</strong>
              <p className="hint">{t('tg.noSlotsHint')}</p>
              <div><a className="btn small" href={PRICING_URL} target="_blank" rel="noreferrer">{t('plan.seePlans')}</a></div>
            </div>
          )}
        </>
      )}

      {local && testedHosts(all).length === 0 && (
        <div className="card empty"><strong>{t('tg.emptyLocal')}</strong>{t('tg.emptyLocalHint')}</div>
      )}
      {testedHosts(all).length > 0 && (
        <section className="panel tested-targets">
          <h2 className="panel-title"><Icon name="target" size={14} />{t('scan.tested')}<span className="panel-n">{testedHosts(all).length}</span></h2>
          <ul className="rows">
            {testedHosts(all).map((h) => (
              <li key={h.host}>
                <a className="row" href={paths.target(h.host)}>
                  <span className="row-text">
                    <span className="row-title">{h.host}</span>
                    <small>{t(h.scans === 1 ? 'scan.scansOne' : 'scan.scansN', { n: h.scans })} · {ago(h.last)}</small>
                  </span>
                  <Icon name="arrow" size={12} />
                </a>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
