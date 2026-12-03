import { useEffect, useRef, useState } from 'react';
import { api } from '../api/client';
import { PRICING_URL, RESEARCH_URL, SUPPORT_EMAIL, usePlan } from '../lib/plan';
import { LANGUAGES, locale, setLocale, t } from '../lib/i18n';
import { go, paths } from '../lib/routes';
import { Icon, type IconName } from './Icon';
import type { SettingsTab } from './Settings';

const TELEGRAM_URL = 'https://t.me/cyberneurova';
const DISCORD_URL = 'https://discord.gg/fQeMNfHrmj';

/** The account menu above the profile row, laid out like CyberNeurova's. */
export function ProfileMenu({ onSettings, onClose }: {
  onSettings: (tab?: SettingsTab) => void;
  onClose: () => void;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const { me, locked } = usePlan();
  const [sub, setSub] = useState<'' | 'help' | 'lang'>('');
  const account = me?.account ?? null;

  useEffect(() => {
    const outside = (e: MouseEvent) => {
      const t = e.target as Node;
      if (!ref.current?.contains(t) && !(t as Element).closest?.('.profile-row')) onClose();
    };
    const esc = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    document.addEventListener('mousedown', outside);
    document.addEventListener('keydown', esc);
    return () => { document.removeEventListener('mousedown', outside); document.removeEventListener('keydown', esc); };
  }, [onClose]);

  const item = (label: string, icon: IconName, onClick: () => void, extra?: string) => (
    <button type="button" className="menu-item" role="menuitem" onClick={() => { onClose(); onClick(); }}>
      <Icon name={icon} size={15} /><span className="nm">{label}</span>{extra && <small>{extra}</small>}
    </button>
  );
  const open = (url: string) => window.open(url, '_blank', 'noopener,noreferrer');

  const signOut = async () => {
    onClose();
    try { await api.signOut(); } catch { /* the cookie is cleared either way on the next load */ }
    window.location.href = '/?signedout=1';
  };

  return (
    <div className="menu profile-menu" ref={ref} role="menu" aria-label={t('settings.profileMenu')}>
      {account && <div className="menu-who">{account.email || account.name}</div>}
      {item(t('menu.settings'), 'settings', () => onSettings())}
      {item(t('menu.usage'), 'activity', () => onSettings('usage'))}
      {item(t('menu.targets'), 'target', () => go(paths.targets()))}
      {account && !me?.local && item(t('menu.team'), 'grid', () => onSettings('team'))}
      <button type="button" className="menu-item" role="menuitem" aria-expanded={sub === 'lang'} onClick={() => setSub((s) => (s === 'lang' ? '' : 'lang'))}>
        <Icon name="globe" size={15} /><span className="nm">{t('menu.language')}</span>
        <small>{LANGUAGES.find((l) => l.code === locale())?.name}</small>
      </button>
      {sub === 'lang' && (
        <div className="menu-sub menu-langs">
          {LANGUAGES.map((l) => (
            <button key={l.code} type="button" className="menu-item" role="menuitemradio" aria-checked={l.code === locale()}
                    onClick={() => { onClose(); if (l.code !== locale()) setLocale(l.code, account ? api.setLocale : undefined); }}>
              <span className="nm">{l.name}</span>{l.code === locale() && <Icon name="ok" size={13} />}
            </button>
          ))}
        </div>
      )}
      <button type="button" className="menu-item" role="menuitem" aria-expanded={sub === 'help'} onClick={() => setSub((s) => (s === 'help' ? '' : 'help'))}>
        <Icon name="info" size={15} /><span className="nm">{t('menu.help')}</span>
        <Icon name={sub === 'help' ? 'up' : 'down'} size={13} />
      </button>
      {sub === 'help' && (
        <div className="menu-sub">
          {item(t('menu.emailSupport'), 'doc', () => { window.location.href = `mailto:${SUPPORT_EMAIL}?subject=${encodeURIComponent('CN Security')}`; })}
          {item(t('menu.telegram'), 'send', () => open(TELEGRAM_URL))}
          {item(t('menu.discord'), 'agent', () => open(DISCORD_URL))}
        </div>
      )}
      <div className="menu-sep" />
      {account && !me?.local && (locked
        ? item(t('menu.upgrade'), 'shield', () => open(PRICING_URL))
        : item(t('menu.billing'), 'doc', () => onSettings('billing')))}
      {item(t('menu.research'), 'globe', () => open(RESEARCH_URL))}
      {account && (
        <>
          <div className="menu-sep" />
          <button type="button" className="menu-item danger" role="menuitem" onClick={signOut}>
            <Icon name="back" size={15} /><span className="nm">{t('menu.logout')}</span>
          </button>
        </>
      )}
    </div>
  );
}
