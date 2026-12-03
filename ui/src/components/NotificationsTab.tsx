import { useEffect, useState, type FormEvent } from 'react';
import { api } from '../api/client';
import type { NotifyChannel, NotifyChannels, NewNotifyChannel } from '../api/types';
import { ago } from '../lib/format';
import { Icon } from './Icon';
import { Picker } from './Picker';
import { SkeletonLines } from './Skeleton';
import { t } from '../lib/i18n';

type Kind = 'slack' | 'discord' | 'telegram' | 'webhook';

const kinds = (): { value: Kind; label: string; hint: string }[] => [
  { value: 'slack', label: 'Slack', hint: t('settings.notifHintSlack') },
  { value: 'discord', label: 'Discord', hint: t('settings.notifHintDiscord') },
  { value: 'telegram', label: 'Telegram', hint: t('settings.notifHintTelegram') },
  { value: 'webhook', label: 'Webhook', hint: t('settings.notifHintWebhook') },
];

const EVENTS = ['finished', 'failed', 'paused', 'waiting', 'finding'];
const eventLabel = (k: string): string => ({
  finished: t('settings.notifEvFinished'), failed: t('settings.notifEvFailed'), paused: t('settings.notifEvPaused'),
  waiting: t('settings.notifEvWaiting'), finding: t('settings.notifEvFinding'),
} as Record<string, string>)[k] ?? k;

/** A sentence with a {code} slot, the code shown in its own element. */
function withCode(text: string, code: string) {
  const [a, b] = text.split('{code}');
  return <>{a}<code>{code}</code>{b}</>;
}

function AddForm({ onDone, onCancel }: { onDone: (c: NotifyChannel) => void; onCancel: () => void }) {
  const [kind, setKind] = useState<Kind>('slack');
  const [label, setLabel] = useState('');
  const [url, setUrl] = useState('');
  const [token, setToken] = useState('');
  const [chat, setChat] = useState('');
  const [secret, setSecret] = useState('');
  const [events, setEvents] = useState<string[]>(EVENTS);
  const [severity, setSeverity] = useState('high');
  const [projects, setProjects] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    const body: NewNotifyChannel = {
      kind, label: label.trim(), events, min_severity: severity,
      projects: projects.split(',').map((p) => p.trim()).filter(Boolean),
      ...(kind === 'telegram' ? { token: token.trim(), chat_id: chat.trim() } : { url: url.trim() }),
      ...(kind === 'webhook' && secret ? { signing_secret: secret } : {}),
    };
    try {
      onDone(await api.addChannel(body));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="acct-form" onSubmit={submit} autoComplete="off">
      <h4>{t('settings.notifAddTitle')}</h4>
      <div className="acct-grid">
        <label className="field"><span>{t('settings.notifKind')}</span>
          <Picker name={t('settings.notifKind')} field value={kind} options={kinds()} onChange={setKind} />
        </label>
        <label className="field"><span>{t('settings.name')} <small>{t('settings.optional')}</small></span>
          <input value={label} onChange={(e) => setLabel(e.target.value)} placeholder={t('settings.notifNamePh')} autoComplete="off" />
        </label>
        {kind === 'telegram' ? (
          <>
            <label className="field"><span>{t('settings.notifBotToken')}</span>
              <input value={token} onChange={(e) => setToken(e.target.value)} type="password" required autoComplete="off" placeholder="123456:ABC…" />
            </label>
            <label className="field"><span>{t('settings.notifChatId')}</span>
              <input value={chat} onChange={(e) => setChat(e.target.value)} required autoComplete="off" placeholder="-1001234567890" />
            </label>
          </>
        ) : (
          <label className="field"><span>{t('settings.notifAddress')}</span>
            <input value={url} onChange={(e) => setUrl(e.target.value)} type="password" required autoComplete="off"
                   placeholder={kind === 'slack' ? 'https://hooks.slack.com/services/…' : kind === 'discord' ? 'https://discord.com/api/webhooks/…' : 'https://…'} />
          </label>
        )}
        {kind === 'webhook' && (
          <label className="field"><span>{t('settings.notifSecret')} <small>{t('settings.notifSecretHint')}</small></span>
            <input value={secret} onChange={(e) => setSecret(e.target.value)} type="password" autoComplete="new-password" />
          </label>
        )}
        <label className="field"><span>{t('settings.notifFindingsFrom')}</span>
          <Picker name={t('settings.notifSeverity')} field value={severity} onChange={setSeverity}
                  options={['critical', 'high', 'medium', 'low', 'info'].map((s) => ({ value: s, label: s === 'info' ? t('settings.notifEvery') : t('settings.notifAndUp', { severity: `${s[0].toUpperCase()}${s.slice(1)}` }) }))} />
        </label>
        <label className="field"><span>{t('settings.notifProjects')} <small>{t('settings.notifProjectsHint')}</small></span>
          <input value={projects} onChange={(e) => setProjects(e.target.value)} autoComplete="off" />
        </label>
      </div>
      <fieldset className="nt-events">
        <legend className="hint">{t('settings.notifWhen')}</legend>
        {EVENTS.map((k) => (
          <label key={k} className="check">
            <input type="checkbox" checked={events.includes(k)} onChange={(e) => setEvents((v) => e.target.checked ? [...v, k] : v.filter((x) => x !== k))} />
            <span>{eventLabel(k)}</span>
          </label>
        ))}
      </fieldset>
      {error && <div className="notice" role="alert">{error}</div>}
      <p className="hint">{t('settings.notifSafety')}</p>
      <div className="acct-btns">
        <button type="submit" className="btn small" disabled={busy || events.length === 0}>{busy ? t('settings.notifSending') : t('settings.notifAdd')}</button>
        <button type="button" className="link-btn" onClick={onCancel}>{t('settings.cancel')}</button>
      </div>
    </form>
  );
}

/** Settings → Notifications: where runs report what happened. */
export function NotificationsTab() {
  const [list, setList] = useState<NotifyChannels | null>(null);
  const [error, setError] = useState('');
  const [adding, setAdding] = useState(false);
  const [confirm, setConfirm] = useState<string | null>(null);
  useEffect(() => { api.channels().then(setList, (e) => setError((e as Error).message)); }, []);

  const remove = async (c: NotifyChannel) => {
    try {
      await api.removeChannel(c.id);
      setList((l) => l && { ...l, channels: l.channels.filter((x) => x.id !== c.id) });
    } catch (e) { setError((e as Error).message); } finally { setConfirm(null); }
  };

  return (
    <div className="set-section acct">
      <div className="dg-head">
        <div>
          <h3>{t('settings.notifTitle')}</h3>
          <p className="hint">{t('settings.notifLede')}</p>
        </div>
        {list?.enabled && !adding && (
          <button type="button" className="btn small" onClick={() => setAdding(true)}><Icon name="plus" size={14} />{t('settings.notifAddTitle')}</button>
        )}
      </div>
      {list && !list.enabled && <div className="notice">{withCode(t('settings.notifOff'), 'CN_KEYS_KEY')}</div>}
      {error && <div className="notice" role="alert">{error}</div>}
      {adding && <AddForm onCancel={() => setAdding(false)} onDone={(c) => { setList((l) => l && { ...l, channels: [...l.channels, c] }); setAdding(false); }} />}
      {!list && !error && <SkeletonLines rows={2} label={t('settings.notifLoading')} />}
      {list?.enabled && list.channels.length === 0 && !adding && (
        <div className="empty acct-empty"><Icon name="flag" size={22} /><strong>{t('settings.notifEmptyTitle')}</strong>{t('settings.notifEmpty')}</div>
      )}
      {list && list.channels.length > 0 && (
        <div className="acct-list">
          {list.channels.map((c) => (
            <div key={c.id} className="acct-row">
              <div className="acct-main">
                <b>{c.label}</b>
                <span className="hint">{kinds().find((k) => k.value === c.kind)?.label ?? c.kind} · {c.address}{c.signed ? ` · ${t('settings.notifSigned')}` : ''}</span>
              </div>
              <span className="hint">{(c.events.length ? c.events : EVENTS).map((e) => e === 'finding' ? t('settings.notifFindingsPlus', { severity: c.min_severity }) : e).join(', ')}{c.projects.length ? ` · ${c.projects.join(', ')}` : ''}</span>
              <span className="hint acct-used">{t('settings.notifAdded', { ago: ago(c.created) })}</span>
              <div className="acct-btns">
                {confirm === c.id ? (
                  <>
                    <button type="button" className="link-btn bad-t" onClick={() => remove(c)}>{t('settings.removeNamed', { name: c.label })}</button>
                    <button type="button" className="link-btn" onClick={() => setConfirm(null)}>{t('settings.keep')}</button>
                  </>
                ) : <button type="button" className="link-btn" onClick={() => setConfirm(c.id)}>{t('settings.remove')}</button>}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
