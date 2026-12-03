import { useEffect, useState } from 'react';
import { api } from '../api/client';
import { t } from '../lib/i18n';
import { usePlan } from '../lib/plan';
import { Icon } from './Icon';
import { Logo } from './Logo';
import { ModelKeys } from './ModelKeys';

const SEEN = 'cn.welcome';
export const welcomeSeen = () => { try { return localStorage.getItem(SEEN) === '1'; } catch { return false; } };
const markSeen = () => { try { localStorage.setItem(SEEN, '1'); } catch { /* private mode */ } };

/** Whether any model can be used now: the plan's, or one the person connected. */
export async function hasModels(): Promise<boolean> {
  const [me, keys] = await Promise.all([api.me(), api.modelKeys()]);
  return !!me.account || keys.keys.length > 0;
}

/** The app's first screen: connect a model before starting. */
export function Welcome({ onDone }: { onDone: () => void }) {
  const { me } = usePlan();
  const [ready, setReady] = useState(false);
  // Signing in happens in the browser, and a key may be added here: look again.
  useEffect(() => {
    const look = () => { hasModels().then(setReady, () => {}); };
    look();
    const timer = window.setInterval(look, 2500);
    return () => window.clearInterval(timer);
  }, []);
  const done = () => { markSeen(); onDone(); };
  return (
    <div className="onboard">
      <div className="onboard-card">
        <div className="onboard-brand"><Logo size={28} />CN Security</div>
        <h1>{t('welcome.title')}</h1>
        <p className="lede">{t('welcome.lede')}</p>
        {me?.signin_enabled && !me.account && (
          <button type="button" className="btn welcome-signin" onClick={() => { window.location.href = '/auth/login?next=%2F'; }}>
            <Icon name="user" size={16} />{t('welcome.signIn')}
          </button>
        )}
        {me?.account && <p className="hint">{t('lm.signedIn', { name: me.account.name || me.account.email || '' })}</p>}
        <ModelKeys welcome />
        <div className="co-actions">
          {!ready && <button type="button" className="btn outline" onClick={done}>{t('welcome.later')}</button>}
          {ready && <button type="button" className="btn" onClick={done}>{t('welcome.start')}</button>}
        </div>
      </div>
    </div>
  );
}
