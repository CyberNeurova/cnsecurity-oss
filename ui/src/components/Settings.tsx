import { useEffect, useRef, useState } from 'react';
import { api } from '../api/client';
import { Locked, usePlan } from '../lib/plan';
import { go, paths } from '../lib/routes';
import { settings } from '../lib/settings';
import { Diagnostics } from './Diagnostics';
import { Icon, type IconName } from './Icon';
import { Account } from './Account';
import { BillingTab } from './BillingTab';
import { ProtectedTab } from './ProtectedTab';
import { UsageTab } from './UsageTab';
import { NotificationsTab } from './NotificationsTab';
import { ModelKeys } from './ModelKeys';
import { SavedLogins } from './SavedLogins';
import { UpdateSection } from './Updates';
import { TeamTab } from './TeamTab';
import { LANGUAGES, locale, setLocale, t } from '../lib/i18n';
import type { Dict } from '../i18n/en';

export type SettingsTab = 'general' | 'account' | 'team' | 'billing' | 'usage' | 'targets' |
  'models' | 'logins' | 'protected' | 'notifications' | 'diagnostics' | 'developer';

type TabDef = { id: SettingsTab; label: keyof Dict; icon: IconName; locked?: boolean; localOnly?: boolean; serverOnly?: boolean; ownKeys?: boolean };

const GROUPS: { label: keyof Dict; tabs: TabDef[] }[] = [
  { label: 'set.group.account', tabs: [
    { id: 'general', label: 'set.general', icon: 'sliders' },
    { id: 'account', label: 'set.account', icon: 'user' },
    { id: 'team', label: 'set.team', icon: 'grid', serverOnly: true },
    // The server's own: the app on a computer rents nothing, and plans are bought on the web.
    { id: 'billing', label: 'set.billing', icon: 'doc', serverOnly: true },
    { id: 'usage', label: 'set.usage', icon: 'activity' },
  ] },
  { label: 'set.group.testing', tabs: [
    { id: 'targets', label: 'set.targets', icon: 'target', serverOnly: true },
    // Open on a free plan too: a CyberNeurova API key with credit unlocks CN Security.
    { id: 'models', label: 'set.models', icon: 'chip', ownKeys: true },
    { id: 'logins', label: 'set.logins', icon: 'agent', locked: true },
    { id: 'protected', label: 'set.protected', icon: 'shield', locked: true },
    { id: 'notifications', label: 'set.notifications', icon: 'send', locked: true },
  ] },
  { label: 'set.group.advanced', tabs: [
    { id: 'diagnostics', label: 'set.diagnostics', icon: 'terminal', localOnly: true },
    { id: 'developer', label: 'set.developer', icon: 'code', localOnly: true },
  ] },
];

function Radio<T extends string>({ name, options, value, onChange }: {
  name: string;
  options: { value: T; label: string }[];
  value: T;
  onChange: (v: T) => void;
}) {
  return (
    <div className="radio-group" role="radiogroup">
      {options.map(o => (
        <label key={o.value} className={`radio-opt${value === o.value ? ' on' : ''}`}>
          <input type="radio" name={name} value={o.value} checked={value === o.value}
                 onChange={() => onChange(o.value)} />
          {o.label}
        </label>
      ))}
    </div>
  );
}

function SettingRow({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <div className="set-row">
      <div className="set-label">
        <span>{label}</span>
        {hint && <small>{hint}</small>}
      </div>
      <div className="set-ctrl">{children}</div>
    </div>
  );
}

function GeneralTab({ onTheme }: { onTheme: (t: 'system' | 'light' | 'dark') => void }) {
  const [textSize, setTextSize] = useState(settings.textSize);
  const [chatFont, setChatFont] = useState(settings.chatFont);
  const [motion, setMotion] = useState(settings.motion);
  const [sendWith, setSendWith] = useState(settings.sendWith);
  const [wrapLines, setWrapLines] = useState(settings.wrapLines);

  const themeFromDom = (): 'system' | 'light' | 'dark' => {
    const stored = (() => { try { return localStorage.getItem('cn.theme'); } catch { return null; } })();
    return stored === 'light' || stored === 'dark' ? stored : 'system';
  };
  const [theme, setTheme] = useState<'system' | 'light' | 'dark'>(themeFromDom);

  return (
    <div className="set-section">
      <UpdateSection />
      <h3>{t('set.theme')}</h3>
      <SettingRow label={t('set.appearance')}>
        <Radio name="theme"
          options={[{ value: 'system', label: t('set.system') }, { value: 'light', label: t('set.light') }, { value: 'dark', label: t('set.dark') }]}
          value={theme}
          onChange={v => { setTheme(v); onTheme(v); }} />
      </SettingRow>

      <h3>{t('set.language')}</h3>
      <SettingRow label={t('set.language')} hint={t('set.languageHint')}>
        <select value={locale()} aria-label={t('set.language')} onChange={e => setLocale(e.target.value, api.setLocale)}>
          {LANGUAGES.map(l => <option key={l.code} value={l.code}>{l.name}</option>)}
        </select>
      </SettingRow>

      <h3>{t('set.text')}</h3>
      <SettingRow label={t('set.chatFont')}>
        <Radio name="chatFont"
          options={[{ value: 'sans', label: t('set.default') }, { value: 'mono', label: t('set.mono') }]}
          value={chatFont}
          onChange={v => { setChatFont(v); settings.setChatFont(v); }} />
      </SettingRow>
      <SettingRow label={t('set.textSize')}>
        <Radio name="textSize"
          options={[{ value: 'small', label: t('set.small') }, { value: 'medium', label: t('set.medium') }, { value: 'large', label: t('set.large') }]}
          value={textSize}
          onChange={v => { setTextSize(v); settings.setTextSize(v); }} />
      </SettingRow>

      <h3>{t('set.behaviour')}</h3>
      <SettingRow label={t('set.motion')} hint={t('set.motionHint')}>
        <Radio name="motion"
          options={[{ value: 'on', label: t('set.on') }, { value: 'reduced', label: t('set.reduced') }]}
          value={motion}
          onChange={v => { setMotion(v); settings.setMotion(v); }} />
      </SettingRow>
      <SettingRow label={t('set.sendWith')}>
        <Radio name="sendWith"
          options={[{ value: 'enter', label: 'Enter' }, { value: 'cmd-enter', label: '⌘ Enter' }]}
          value={sendWith}
          onChange={v => { setSendWith(v); settings.setSendWith(v); }} />
      </SettingRow>
      <SettingRow label={t('set.wrap')} hint={t('set.wrapHint')}>
        <label className="toggle">
          <input type="checkbox" checked={wrapLines} onChange={e => { setWrapLines(e.target.checked); settings.setWrapLines(e.target.checked); }} />
          <span />
        </label>
      </SettingRow>
    </div>
  );
}

function DeveloperTab() {
  const [url, setUrl] = useState(settings.engineUrl);

  return (
    <div className="set-section">
      <h3>{t('settings.devEngine')}</h3>
      <SettingRow label={t('settings.devEngineUrl')} hint={t('settings.devEngineHint')}>
        <input value={url} onChange={e => setUrl(e.target.value)}
               onBlur={() => settings.setEngineUrl(url.trim())}
               placeholder="http://127.0.0.1:7711"
               style={{ maxWidth: '17.5rem' }} />
      </SettingRow>
      <h3>{t('settings.devToken')}</h3>
      <p className="hint" style={{ marginBottom: '0.5rem' }}>{t('settings.devTokenHint')}</p>
      <input type="password" autoComplete="off" placeholder={t('settings.devTokenPh')} style={{ maxWidth: '17.5rem' }}
             onBlur={e => { try { const v = e.target.value.trim(); if (v) localStorage.setItem('cn.token', v); } catch { /* */ } }} />
    </div>
  );
}

export function Settings({ open, tab: initial, onClose, onTheme }: {
  open: boolean;
  /** The tab to open on. */
  tab?: SettingsTab;
  onClose: () => void;
  onTheme: (t: 'system' | 'light' | 'dark') => void;
}) {
  const { me, locked } = usePlan();
  const [tab, setTab] = useState<SettingsTab>(initial ?? 'general');
  const dialogRef = useRef<HTMLDivElement>(null);
  const local = !me || me.local || !me.signin_enabled;

  useEffect(() => { if (open) setTab(initial ?? 'general'); }, [open, initial]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div className="modal-backdrop" onClick={e => { if (e.target === e.currentTarget) onClose(); }} role="dialog" aria-modal="true" aria-label={t('set.title')}>
      <div className="modal settings-modal" ref={dialogRef}>
        <div className="modal-side">
          <p className="modal-title">{t('set.title')}</p>
          <nav>
            {GROUPS.map(g => {
              const tabs = g.tabs.filter(x => (!x.localOnly || local) && !(x.serverOnly && (!me || me.local)) && !(x.ownKeys && me?.own_keys === false));
              if (tabs.length === 0) return null;
              return (
                <div key={g.label} className="modal-group">
                  <p className="modal-group-label">{t(g.label)}</p>
                  {tabs.map(x => (
                    <button key={x.id} type="button"
                            className={`modal-tab${tab === x.id ? ' on' : ''}`}
                            aria-current={tab === x.id ? 'page' : undefined}
                            onClick={() => setTab(x.id)}>
                      <Icon name={x.icon} size={14} /><span>{t(x.label)}</span>
                      {locked && x.locked && <span className="tab-lock" title={t('set.paidTitle')}>{t('set.paid')}</span>}
                    </button>
                  ))}
                </div>
              );
            })}
          </nav>
        </div>
        <div className="modal-body">
          <button type="button" className="modal-close icon-btn" onClick={onClose} aria-label={t('set.close')}>
            <Icon name="bad" size={16} />
          </button>
          <TabBody tab={tab} onTheme={onTheme} onClose={onClose} />
        </div>
      </div>
    </div>
  );
}

/** One settings tab's content: in the dialog, or as a page of its own. */
function TabBody({ tab, onTheme, onClose }: { tab: SettingsTab; onTheme: (t: 'system' | 'light' | 'dark') => void; onClose: () => void }) {
  const { me } = usePlan();
  const local = !me || me.local || !me.signin_enabled;
  const gate = (node: React.ReactNode) => <Locked>{node}</Locked>;
  return (
    <>
      {tab === 'general' && <GeneralTab onTheme={onTheme} />}
      {tab === 'account' && <Account />}
      {tab === 'team' && !me?.local && <TeamTab />}
      {tab === 'billing' && !me?.local && <BillingTab />}
      {tab === 'usage' && <UsageTab />}
      {tab === 'targets' && <TargetsTab onClose={onClose} />}
      {tab === 'models' && (me?.own_keys === false ? <p className="hint">{t('set.modelsByServer')}</p> : <ModelKeys />)}
      {tab === 'logins' && gate(<SavedLogins />)}
      {tab === 'protected' && gate(<ProtectedTab />)}
      {tab === 'notifications' && gate(<NotificationsTab />)}
      {tab === 'diagnostics' && local && <Diagnostics />}
      {tab === 'developer' && local && <DeveloperTab />}
    </>
  );
}

/** A Platform page (Models & keys, Usage, Notifications, Billing…): the
 * settings tab on its own page, in the sidebar's Platform group. */
export function SettingsPage({ tab, onTheme }: { tab: SettingsTab; onTheme: (t: 'system' | 'light' | 'dark') => void }) {
  const def = GROUPS.flatMap((g) => g.tabs).find((x) => x.id === tab);
  return (
    <div className="page settings-page">
      <header className="page-head"><div><h1>{def ? t(def.label) : t('set.title')}</h1></div></header>
      <div className="panel settings-panel">
        <TabBody tab={tab} onTheme={onTheme} onClose={() => {}} />
      </div>
    </div>
  );
}

/** Settings → Targets: a short summary; the full list lives on its own page. */
function TargetsTab({ onClose }: { onClose: () => void }) {
  const { me } = usePlan();
  const local = !!me?.local;
  const [n, setN] = useState<{ used: number; allowed: number } | null>(null);
  const [error, setError] = useState('');
  // The local app has no slots: only the link to the targets it tested.
  useEffect(() => {
    if (!me || local) return;
    api.slots().then(l => setN({ used: l.used, allowed: l.allowed }), e => setError((e as Error).message));
  }, [me, local]);
  return (
    <div className="set-section">
      <h3>{t('set.targets')}</h3>
      <p className="hint">{local ? t('tg.ledeLocal') : t('tg.lede')}</p>
      {error && <div className="notice" role="alert">{error}</div>}
      {n && <p><b>{n.allowed === 1 ? t('tg.inUseOne', { used: n.used }) : t('tg.inUse', { used: n.used, allowed: n.allowed })}</b></p>}
      <div style={{ marginTop: '0.75rem' }}>
        <button type="button" className="btn small" onClick={() => { onClose(); go(paths.targets()); }}>
          <Icon name="target" size={14} />{t('tg.title')}
        </button>
      </div>
    </div>
  );
}
