import { useState, type FormEvent } from 'react';
import { api } from '../api/client';
import type { AccountInfo, CompanyInput } from '../api/types';
import { countryName, t } from '../lib/i18n';
import { Icon } from './Icon';
import { Logo } from './Logo';

export const WORKERS = ['1-10', '11-50', '51-200', '201-1000', '1001-5000', '5000+'];

/** Every country code Intl knows, by name in the current language. */
function countries(): { code: string; name: string }[] {
  const codes = 'AF AL DZ AD AO AG AR AM AU AT AZ BS BH BD BB BY BE BZ BJ BT BO BA BW BR BN BG BF BI KH CM CA CV CF TD CL CN CO KM CG CD CR CI HR CU CY CZ DK DJ DM DO EC EG SV GQ ER EE SZ ET FJ FI FR GA GM GE DE GH GR GD GT GN GW GY HT HN HK HU IS IN ID IR IQ IE IL IT JM JP JO KZ KE KI KW KG LA LV LB LS LR LY LI LT LU MO MG MW MY MV ML MT MH MR MU MX FM MD MC MN ME MA MZ MM NA NR NP NL NZ NI NE NG MK NO OM PK PW PS PA PG PY PE PH PL PT QA RO RU RW KN LC VC WS SM ST SA SN RS SC SL SG SK SI SB SO ZA KR SS ES LK SD SR SE CH SY TW TJ TZ TH TL TG TO TT TN TR TM TV UG UA AE GB US UY UZ VU VE VN YE ZM ZW'.split(' ');
  return codes.map((code) => ({ code, name: countryName(code) })).sort((a, b) => a.name.localeCompare(b.name));
}

/** The company form, used at sign-up and in Settings → Team. */
export function CompanyForm({ initial, country, submitLabel, busyLabel, onSubmit, onBack }: {
  initial?: CompanyInput;
  country?: string | null;
  submitLabel: string;
  busyLabel: string;
  onSubmit: (c: CompanyInput) => Promise<void>;
  onBack?: () => void;
}) {
  const [c, setC] = useState<CompanyInput>({ country: country ?? '', slots_wanted: 1, workers: '1-10', ...initial });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const set = (k: keyof CompanyInput) => (e: { target: { value: string } }) =>
    setC((x) => ({ ...x, [k]: k === 'slots_wanted' ? Math.max(1, Number(e.target.value) || 1) : e.target.value }));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try { await onSubmit(c); } catch (err) { setError((err as Error).message); } finally { setBusy(false); }
  };

  return (
    <form className="co-form" onSubmit={submit}>
      <div className="co-grid">
        <label className="field span2"><span>{t('ob.name')}</span>
          <input value={c.name ?? ''} onChange={set('name')} required maxLength={120} autoComplete="organization" /></label>
        <label className="field"><span>{t('ob.website')}</span>
          <input value={c.website ?? ''} onChange={set('website')} placeholder="https://" inputMode="url" autoComplete="url" maxLength={200} /></label>
        <label className="field"><span>{t('ob.country')}</span>
          <select value={c.country ?? ''} onChange={set('country')}>
            <option value="">—</option>
            {countries().map((x) => <option key={x.code} value={x.code}>{x.name}</option>)}
          </select></label>
        <label className="field"><span>{t('ob.workers')}</span>
          <select value={c.workers ?? '1-10'} onChange={set('workers')}>
            {WORKERS.map((w) => <option key={w} value={w}>{w}</option>)}
          </select></label>
        <label className="field"><span>{t('ob.slots')}</span>
          <input type="number" min={1} max={1000} value={c.slots_wanted ?? 1} onChange={set('slots_wanted')} />
          <small>{t('ob.slotsHint')}</small></label>
        <label className="field"><span>{t('ob.industry')}</span>
          <input value={c.industry ?? ''} onChange={set('industry')} placeholder={t('ob.industryPh')} maxLength={80} /></label>
        <label className="field"><span>{t('ob.role')}</span>
          <input value={c.contact_role ?? ''} onChange={set('contact_role')} placeholder={t('ob.rolePh')} maxLength={80} autoComplete="organization-title" /></label>
        <label className="field span2"><span>{t('ob.details')}</span>
          <textarea value={c.details ?? ''} onChange={set('details')} placeholder={t('ob.detailsPh')} rows={3} maxLength={2000} /></label>
      </div>
      {error && <div className="notice" role="alert">{error}</div>}
      <div className="co-actions">
        {onBack && <button type="button" className="btn outline" onClick={onBack} disabled={busy}>{t('ob.back')}</button>}
        <button type="submit" className="btn" disabled={busy || !c.name?.trim()}>{busy ? busyLabel : submitLabel}</button>
      </div>
    </form>
  );
}

/** First visit after signing in: individual or company, and any invites waiting. */
export function Onboarding({ account, onDone }: { account: AccountInfo; onDone: (a: AccountInfo) => void }) {
  const [choice, setChoice] = useState<'individual' | 'company' | null>(null);
  const [step, setStep] = useState<'choose' | 'company'>('choose');
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');

  const run = async (key: string, fn: () => Promise<AccountInfo | void>) => {
    setBusy(key);
    setError('');
    try { const a = await fn(); if (a) onDone(a); } catch (e) { setError((e as Error).message); } finally { setBusy(''); }
  };

  const go = () => {
    if (choice === 'company') setStep('company');
    else if (choice === 'individual') run('individual', () => api.onboard('individual'));
  };

  return (
    <div className="onboard">
      <div className="onboard-card">
        <div className="onboard-brand"><Logo size={28} />CN Security</div>

        {account.invites.length > 0 && step === 'choose' && (
          <div className="ob-invites">
            <p className="sec-label">{t('ob.invites')}</p>
            {account.invites.map((i) => (
              <div key={i.id} className="ob-invite">
                <span className="mode-ic"><Icon name="agent" size={16} /></span>
                <span className="ob-invite-text">{i.invited_by ? t('ob.inviteFrom', { who: i.invited_by, company: i.company }) : t('ob.inviteNoWho', { company: i.company })}</span>
                <button type="button" className="btn small outline" disabled={!!busy}
                        onClick={() => run('decline' + i.id, async () => { await api.declineInvite(i.id); return api.account(); })}>{t('ob.decline')}</button>
                <button type="button" className="btn small" disabled={!!busy}
                        onClick={() => run('join' + i.id, () => api.acceptInvite(i.id))}>{t('ob.join')}</button>
              </div>
            ))}
          </div>
        )}

        {step === 'choose' && (
          <>
            <h1>{t('ob.title')}</h1>
            <p className="lede">{t('ob.lede')}</p>
            <div className="ob-choices" role="radiogroup" aria-label={t('acct.type')}>
              {(['individual', 'company'] as const).map((k) => (
                <button key={k} type="button" role="radio" aria-checked={choice === k}
                        className={'ob-choice' + (choice === k ? ' on' : '')} onClick={() => setChoice(k)}>
                  <span className="ob-ic"><Icon name={k === 'individual' ? 'user' : 'grid'} size={22} /></span>
                  <b>{t(k === 'individual' ? 'ob.individual' : 'ob.company')}</b>
                  <span>{t(k === 'individual' ? 'ob.individualHint' : 'ob.companyHint')}</span>
                  <i className="ob-radio" aria-hidden="true" />
                </button>
              ))}
            </div>
            {error && <div className="notice" role="alert">{error}</div>}
            <div className="co-actions">
              <button type="button" className="btn" disabled={!choice || !!busy} onClick={go}>
                {busy === 'individual' ? t('ob.creating') : t('ob.continue')}
              </button>
            </div>
          </>
        )}

        {step === 'company' && (
          <>
            <h1>{t('ob.companyTitle')}</h1>
            <p className="lede">{t('ob.companyLede')}</p>
            <CompanyForm country={account.country} submitLabel={t('ob.create')} busyLabel={t('ob.creating')}
                         onBack={() => setStep('choose')}
                         onSubmit={async (c) => { onDone(await api.onboard('company', c)); }} />
          </>
        )}
      </div>
    </div>
  );
}
