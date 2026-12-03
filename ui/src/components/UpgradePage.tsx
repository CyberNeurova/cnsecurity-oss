import { t } from '../lib/i18n';
import { PRICING_URL, RESEARCH_URL, usePlan } from '../lib/plan';
import { Icon, type IconName } from './Icon';
import { Logo } from './Logo';

const FEATURES: { icon: IconName; title: 'up.f1' | 'up.f2' | 'up.f3' | 'up.f4'; body: 'up.f1b' | 'up.f2b' | 'up.f3b' | 'up.f4b' }[] = [
  { icon: 'target', title: 'up.f1', body: 'up.f1b' },
  { icon: 'shield', title: 'up.f2', body: 'up.f2b' },
  { icon: 'flag', title: 'up.f3', body: 'up.f3b' },
  { icon: 'globe', title: 'up.f4', body: 'up.f4b' },
];

/** What a signed-in person without access sees instead of the app's pages. */
/** `onSettings` opens Settings, on the given tab. */
export function UpgradePage({ onSettings }: { onSettings: (tab?: 'models') => void }) {
  const { label, account, me } = usePlan();
  return (
    <div className="narrow upgrade-page">
      <div className="up-hero">
        <Logo size={44} />
        <p className="eyebrow">{t('up.eyebrow')}</p>
        <h1>{t('up.title')}</h1>
        <p className="lede">{t('up.lede', { plan: label })}</p>
        <div className="up-ctas">
          <a className="btn" href={PRICING_URL} target="_blank" rel="noreferrer">{t('up.cta')}<Icon name="arrow" size={15} /></a>
          <a className="btn outline" href={RESEARCH_URL} target="_blank" rel="noreferrer">{t('up.learn')}</a>
        </div>
      </div>
      {me?.own_keys !== false && <div className="card up-key">
        <span className="mode-ic"><Icon name="chip" size={17} /></span>
        <div>
          <b>{t('up.keyTitle')}</b>
          <p className="hint">{account?.key_empty ? t('up.keyEmpty') : t('up.keyBody')}</p>
        </div>
        <button type="button" className="btn small outline" onClick={() => onSettings('models')}>{t('up.keyCta')}</button>
      </div>}
      <div className="up-grid">
        {FEATURES.map((f) => (
          <div key={f.title} className="up-card">
            <span className="mode-ic"><Icon name={f.icon} size={17} /></span>
            <b>{t(f.title)}</b>
            <span>{t(f.body)}</span>
          </div>
        ))}
      </div>
      <p className="hint up-foot">
        {t('up.after')}{' '}
        <a className="link-btn" href="/auth/login?next=%2F">{t('up.refresh')}</a>
        {' · '}
        <button type="button" className="link-btn" onClick={() => onSettings()}>{t('menu.settings')}</button>
      </p>
    </div>
  );
}
