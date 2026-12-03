import { createContext, useContext, type ReactNode } from 'react';
import type { AccountInfo, Me } from '../api/types';
import { Icon } from '../components/Icon';
import { t } from './i18n';
import type { Dict } from '../i18n/en';

/** CyberNeurova plans that include CN Security (same list as the server's PAID_TIERS). */
export const PAID_TIERS = ['starter', 'premium', 'pro', 'pro_max'];
export const PRICING_URL = 'https://chat.cyberneurova.ai/pricing';
export const SUPPORT_EMAIL = 'support@cyberneurova.com';
export const RESEARCH_URL = 'https://cnsecurity.cyberneurova.com';

export interface Plan {
  me: Me | null;
  /** Account type, workspace and access from the server (`/v1/account`). */
  account: AccountInfo | null;
  /** Signed in with CyberNeurova without access (no paid plan, no paid company slot): look, don't touch. */
  locked: boolean;
  /** "Pro plan", "Free plan", or "" when there is no account (a local app). */
  label: string;
  /** Reload the account (after onboarding, joining, a purchase). */
  refresh: () => void;
}

export function planOf(me: Me | null, account: AccountInfo | null, refresh: () => void): Plan {
  const tier = me?.account?.tier ?? 'free';
  const signedIn = !!me?.signin_enabled && !me.local && !!me.account;
  const locked = signedIn && (account ? !account.access : !PAID_TIERS.includes(tier));
  const key = `plan.${tier}` as keyof Dict;
  const label = me?.account ? (t(key) !== key ? t(key) : `${tier} plan`) : '';
  return { me, account, locked, label, refresh };
}

export const PlanContext = createContext<Plan>({ me: null, account: null, locked: false, label: '', refresh: () => {} });
export const usePlan = () => useContext(PlanContext);

/** The one line someone without access sees wherever an action is locked. */
export function UpgradeNote({ compact = false }: { compact?: boolean }) {
  return (
    <div className={'upgrade-note' + (compact ? ' compact' : '')} role="note">
      <Icon name="shield" size={15} />
      <span>{t('plan.upgradeNote')}</span>
      <a className="btn small" href={PRICING_URL} target="_blank" rel="noreferrer">{t('plan.seePlans')}</a>
    </div>
  );
}

/** Wraps an area whose controls need access: for a locked account, every control inside is disabled. */
export function Locked({ children, note = true }: { children: ReactNode; note?: boolean }) {
  const { locked } = usePlan();
  if (!locked) return <>{children}</>;
  return (
    <>
      {note && <UpgradeNote compact />}
      <fieldset className="lock-fs" disabled aria-disabled="true">{children}</fieldset>
    </>
  );
}
