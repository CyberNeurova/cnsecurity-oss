import { useEffect, useState, type FormEvent } from 'react';
import { api } from '../api/client';
import type { AccountInput, SavedAccount } from '../api/types';
import { ago } from '../lib/format';
import { Icon } from './Icon';
import { SkeletonLines } from './Skeleton';
import { t } from '../lib/i18n';

function statusOf(a: SavedAccount): { tone: 'ok' | 'warn' | 'muted'; text: string } {
  if (a.status && !a.status.signed_in) return { tone: 'warn', text: t('settings.loginsFailed', { ago: ago(a.status.at) }) };
  if (a.session) {
    const restored = a.status?.how === 'restored';
    return { tone: 'ok', text: a.status ? t(restored ? 'settings.loginsRestored' : 'settings.loginsSignedIn', { ago: ago(a.status.at) }) : t('settings.loginsSessionSaved', { ago: a.session.saved ? ago(a.session.saved) : '' }) };
  }
  return { tone: 'muted', text: t('settings.loginsNotSignedIn') };
}

/** A sentence with a {code} slot, the code shown in its own element. */
function withCode(text: string, code: string) {
  const [a, b] = text.split('{code}');
  return <>{a}<code>{code}</code>{b}</>;
}

/** Add or change one saved login. Secrets only go in: an edit leaves them empty to keep them. */
function AccountForm({ editing, onDone, onCancel }: {
  editing: SavedAccount | null;
  onDone: (a: SavedAccount) => void;
  onCancel: () => void;
}) {
  const [name, setName] = useState(editing?.name ?? '');
  const [loginUrl, setLoginUrl] = useState(editing?.login_url ?? '');
  const [username, setUsername] = useState(editing?.username ?? '');
  const [password, setPassword] = useState('');
  const [otp, setOtp] = useState('');
  const [removeOtp, setRemoveOtp] = useState(false);
  const [notes, setNotes] = useState(editing?.notes ?? '');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    const body: AccountInput = { name: name.trim(), login_url: loginUrl.trim(), username: username.trim(), notes };
    if (password) body.password = password;
    if (otp) body.otp_secret = otp;
    else if (removeOtp) body.otp_secret = '';
    try {
      const saved = editing ? await api.updateAccount(editing.id, body) : await api.createAccount(body);
      setPassword('');
      setOtp('');
      onDone(saved);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="acct-form" onSubmit={submit} autoComplete="off">
      <h4>{editing ? t('settings.editNamed', { name: editing.name }) : t('settings.loginsAddTitle')}</h4>
      <div className="acct-grid">
        <label className="field"><span>{t('settings.name')} <small>{t('settings.loginsNameHint')}</small></span>
          <input value={name} onChange={(e) => setName(e.target.value.toLowerCase())} placeholder="shop-admin" required
                 pattern="[a-z0-9_\-]{1,40}" spellCheck={false} autoComplete="off" />
        </label>
        <label className="field"><span>{t('settings.loginsPage')}</span>
          <input value={loginUrl} onChange={(e) => setLoginUrl(e.target.value)} placeholder="https://shop.example/login" required type="url"
                 spellCheck={false} autoComplete="off" />
        </label>
        <label className="field"><span>{t('settings.loginsUser')}</span>
          <input value={username} onChange={(e) => setUsername(e.target.value)} required spellCheck={false} autoComplete="off" />
        </label>
        <label className="field"><span>{t('settings.loginsPassword')} {editing && <small>{t('settings.keepSaved')}</small>}</span>
          <input value={password} onChange={(e) => setPassword(e.target.value)} type="password" required={!editing}
                 autoComplete="new-password" placeholder={editing ? '••••••••' : ''} />
        </label>
        <label className="field"><span>{t('settings.loginsOtp')} <small>{t('settings.loginsOtpHint')}</small></span>
          <input value={otp} onChange={(e) => { setOtp(e.target.value); setRemoveOtp(false); }} type="password" autoComplete="off"
                 placeholder={editing?.has_otp ? t('settings.loginsOtpKeep') : 'JBSW Y3DP EHPK 3PXP'} />
        </label>
        <label className="field"><span>{t('settings.loginsNotes')} <small>{t('settings.loginsNotesHint')}</small></span>
          <input value={notes} onChange={(e) => setNotes(e.target.value)} autoComplete="off" />
        </label>
      </div>
      {editing?.has_otp && !otp && (
        <label className="check"><input type="checkbox" checked={removeOtp} onChange={(e) => setRemoveOtp(e.target.checked)} /><span>{t('settings.loginsRemoveOtp')}</span></label>
      )}
      <p className="hint">{t('settings.loginsSafety')}</p>
      {error && <div className="notice" role="alert">{error}</div>}
      <div className="acct-actions">
        <button type="button" className="btn outline small" onClick={onCancel} disabled={busy}>{t('settings.cancel')}</button>
        <button type="submit" className="btn small" disabled={busy}>{busy ? t('settings.saving') : editing ? t('settings.saveChanges') : t('settings.loginsSave')}</button>
      </div>
    </form>
  );
}

/** Settings → Saved logins: the accounts the agent's browser can sign in with, and their sessions. */
export function SavedLogins() {
  const [enabled, setEnabled] = useState(true);
  const [list, setList] = useState<SavedAccount[] | null>(null);
  const [error, setError] = useState('');
  const [editing, setEditing] = useState<SavedAccount | 'new' | null>(null);
  const [confirm, setConfirm] = useState<string | null>(null);

  const load = () => api.accounts().then((r) => { setEnabled(r.enabled); setList(r.accounts); }, (e) => setError((e as Error).message));
  useEffect(() => { load(); }, []);

  const upsert = (a: SavedAccount) => {
    setList((l) => [...(l ?? []).filter((x) => x.id !== a.id), a].sort((x, y) => x.name.localeCompare(y.name)));
    setEditing(null);
  };
  const forget = async (a: SavedAccount) => {
    try { upsert(await api.forgetSession(a.id)); } catch (e) { setError((e as Error).message); }
  };
  const remove = async (a: SavedAccount) => {
    try { await api.deleteAccount(a.id); setList((l) => (l ?? []).filter((x) => x.id !== a.id)); setConfirm(null); }
    catch (e) { setError((e as Error).message); }
  };

  return (
    <div className="set-section acct">
      <div className="dg-head">
        <div>
          <h3>{t('settings.loginsTitle')}</h3>
          <p className="hint">{t('settings.loginsLede')}</p>
        </div>
        {enabled && editing === null && (
          <button type="button" className="btn small" onClick={() => setEditing('new')}><Icon name="plus" size={14} />{t('settings.loginsAdd')}</button>
        )}
      </div>
      {!enabled && <div className="notice">{withCode(t('settings.loginsOff'), 'CN_ACCOUNTS_KEY')}</div>}
      {error && <div className="notice" role="alert">{error}</div>}
      {editing !== null && (
        <AccountForm editing={editing === 'new' ? null : editing} onDone={upsert} onCancel={() => setEditing(null)} />
      )}
      {enabled && list === null && !error && <SkeletonLines rows={3} label={t('settings.loginsLoading')} />}
      {enabled && list?.length === 0 && editing === null && (
        <div className="empty acct-empty"><Icon name="user" size={22} /><strong>{t('settings.loginsEmptyTitle')}</strong>
          {t('settings.loginsEmpty')}</div>
      )}
      {list && list.length > 0 && (
        <div className="acct-list">
          {list.map((a) => {
            const st = statusOf(a);
            return (
              <div key={a.id} className="acct-row">
                <div className="acct-main">
                  <b className="mono">{a.name}</b>
                  <span className="hint">{a.site} · {a.username}{a.has_otp ? ` · ${t('settings.loginsHasOtp')}` : ''}</span>
                </div>
                <span className={'acct-status ' + st.tone}><span className="dot" />{st.text}</span>
                <span className="hint acct-used">{a.last_used ? t('settings.usedAgo', { ago: ago(a.last_used) }) : t('settings.neverUsed')}</span>
                <div className="acct-btns">
                  {a.session && <button type="button" className="link-btn" onClick={() => forget(a)} title={t('settings.loginsForgetTitle')}>{t('settings.loginsForget')}</button>}
                  <button type="button" className="link-btn" onClick={() => setEditing(a)}>{t('settings.edit')}</button>
                  {confirm === a.id ? (
                    <>
                      <button type="button" className="link-btn bad-t" onClick={() => remove(a)}>{t('settings.deleteNamed', { name: a.name })}</button>
                      <button type="button" className="link-btn" onClick={() => setConfirm(null)}>{t('settings.keep')}</button>
                    </>
                  ) : (
                    <button type="button" className="link-btn" onClick={() => setConfirm(a.id)}>{t('settings.delete')}</button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
