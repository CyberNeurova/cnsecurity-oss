import { BackupModels } from './BackupModels';
import { useEffect, useState, type FormEvent } from 'react';
import { api } from '../api/client';
import type { ModelKey, ModelKeysList, ProviderInfo } from '../api/types';
import { ago } from '../lib/format';
import { Icon, type IconName } from './Icon';
import { LocalModels } from './LocalModels';
import { Picker } from './Picker';
import { SkeletonLines } from './Skeleton';
import { t } from '../lib/i18n';
import { usePlan } from '../lib/plan';

/** The ways to connect a model, in the order people should try them. */
type Way = 'account' | 'cyberneurova' | 'provider' | 'custom' | 'local';

const inWay = (way: Way, p: ProviderInfo) =>
  way === 'cyberneurova' ? p.kind === 'cyber_neurova'
    : way === 'provider' ? p.kind === 'cloud' || p.kind === 'own_address'
    : way === 'custom' ? p.kind === 'custom'
    : false;

function statusOf(k: ModelKey): { tone: 'ok' | 'warn' | 'muted'; text: string } {
  if (!k.check) return { tone: 'muted', text: t('settings.keysNotChecked') };
  if (!k.check.ok) return { tone: 'warn', text: k.check.message || t('settings.keysCheckFailed', { ago: ago(k.check.at) }) };
  return { tone: 'ok', text: t('settings.keysWorking', { ago: ago(k.check.at) }) };
}

/** A sentence with a {code} slot, the code shown in its own element. */
function withCode(text: string, code: string) {
  const [a, b] = text.split('{code}');
  return <>{a}<code>{code}</code>{b}</>;
}

/** Add a key, or change one. A key only goes in: an edit leaves it empty to keep it. */
function KeyForm({ list, way, editing, onDone, onCancel }: {
  list: ModelKeysList;
  way: Way;
  editing: ModelKey | null;
  onDone: (k: ModelKey) => void;
  onCancel: () => void;
}) {
  const allowed = (p: ProviderInfo) => !list.policy || list.policy.includes(p.id);
  const choices = list.providers.filter((p) => allowed(p) && inWay(way, p));
  const [provider, setProvider] = useState(editing?.provider ?? choices[0]?.id ?? '');
  const [label, setLabel] = useState(editing?.label ?? '');
  const [key, setKey] = useState('');
  const [baseUrl, setBaseUrl] = useState(editing?.base_url ?? '');
  const [showAddress, setShowAddress] = useState(!!editing?.base_url);
  const [names, setNames] = useState(editing?.models.filter((m) => m.named).map((m) => m.id).join(', ') ?? '');
  const [company, setCompany] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const spec = list.providers.find((p) => p.id === provider);
  const needsAddress = !!spec?.needs_base_url;
  // Addresses that may not list their models: the person can name them.
  const canName = spec?.kind === 'custom' || spec?.kind === 'own_address';
  const named = names.split(',').map((n) => n.trim()).filter(Boolean);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      const saved = editing
        ? await api.updateModelKey(editing.id, {
          label: label.trim(),
          ...(key.trim() ? { api_key: key.trim() } : {}),
          ...(canName ? { models: named } : {}),
          ...(baseUrl.trim() !== (editing.base_url ?? '') ? { base_url: baseUrl.trim() } : {}),
        })
        : await api.addModelKey({
          provider, label: label.trim() || undefined, api_key: key.trim(),
          base_url: baseUrl.trim() || undefined, models: canName ? named : [], company,
        });
      setKey('');
      onDone(saved);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="acct-form" onSubmit={submit} autoComplete="off">
      <h4>{editing ? t('settings.editNamed', { name: editing.label }) : t(way === 'custom' ? 'lm.wayCustom' : way === 'cyberneurova' ? 'lm.wayKey' : 'settings.keysAddTitle')}</h4>
      <div className="acct-grid">
        {(editing || choices.length > 1) && <div className="field"><span>{t(way === 'custom' ? 'lm.style' : 'settings.keysProvider')}</span>
          <Picker name={t('settings.keysProvider')} field value={provider} disabled={!!editing} onChange={setProvider}
                  options={(editing ? list.providers : choices).map((p) => ({
                    value: p.id, label: p.name,
                  }))} />
        </div>}
        <label className="field"><span>{t('settings.name')} <small>{t('settings.keysNameHint')}</small></span>
          <input value={label} onChange={(e) => setLabel(e.target.value)} placeholder={spec?.name} maxLength={60} />
        </label>
        <label className="field"><span>{t('settings.keysApiKey')} {editing && <small>{t('settings.keepSaved')}</small>}
          {!editing && spec?.keys_url && <a className="link-btn mk-get" href={spec.keys_url} target="_blank" rel="noreferrer">{t('settings.keysGet')}</a>}</span>
          <input value={key} onChange={(e) => setKey(e.target.value)} type="password" autoComplete="new-password"
                 required={!editing && !spec?.keyless} placeholder={editing ? `…${editing.last4}` : ''} spellCheck={false} />
        </label>
        {(needsAddress || showAddress) && (
          <label className="field"><span>{t('settings.keysAddress')} <small>{needsAddress ? t(spec?.anthropic_style ? 'lm.addressAnthropic' : 'lm.addressOpenai') : t('settings.keysAddressInstead', { url: spec?.base_url ?? '' })}</small></span>
            <input value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} type="url" required={needsAddress}
                   placeholder={needsAddress ? (spec?.id === 'azure' ? 'https://your-name.openai.azure.com/openai/v1' : 'https://…/v1') : spec?.base_url} spellCheck={false} />
          </label>
        )}
      </div>
      {canName && (
        <label className="field"><span>{t('lm.names')} <small>{t('lm.namesHint')}</small></span>
          <input value={names} onChange={(e) => setNames(e.target.value)} placeholder="model-one, model-two" spellCheck={false} autoComplete="off" />
        </label>
      )}
      {!needsAddress && !showAddress && (
        <button type="button" className="link-btn mk-more" onClick={() => setShowAddress(true)}>{t('settings.keysOtherAddress')}</button>
      )}
      {!editing && list.company?.admin && (
        <label className="check"><input type="checkbox" checked={company} onChange={(e) => setCompany(e.target.checked)} />
          <span>{t('settings.keysShare')}</span></label>
      )}
      <p className="hint">{t('settings.keysSafety', { provider: spec?.name ?? t('settings.keysTheProvider') })}</p>
      {error && <div className="notice" role="alert">{error}</div>}
      <div className="acct-actions">
        <button type="button" className="btn outline small" onClick={onCancel} disabled={busy}>{t('settings.cancel')}</button>
        <button type="submit" className="btn small" disabled={busy}>{busy ? t('settings.checking') : editing ? t('settings.saveChanges') : t('settings.keysCheckSave')}</button>
      </div>
    </form>
  );
}

/** Admins: which providers the company's runs may use. */
function CompanyPolicy({ list, onChange }: { list: ModelKeysList; onChange: (policy: string[] | null) => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const policy = list.policy ?? null;
  const save = async (next: string[] | null) => {
    setBusy(true);
    setError('');
    try { await api.setProviderPolicy(next); onChange(next); } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  };
  const toggle = (id: string) => {
    const now = policy ?? list.providers.map((p) => p.id);
    const next = now.includes(id) ? now.filter((p) => p !== id) : [...now, id];
    void save(next);
  };
  return (
    <div className="mk-policy">
      <h4>{t('settings.keysPolicyTitle')}</h4>
      <label className="check"><input type="checkbox" checked={policy === null} disabled={busy}
             onChange={(e) => void save(e.target.checked ? null : list.providers.map((p) => p.id))} /><span>{t('settings.keysAnyProvider')}</span></label>
      {policy !== null && (
        <div className="mk-policy-grid">
          {list.providers.map((p) => (
            <label key={p.id} className="check"><input type="checkbox" checked={policy.includes(p.id)} disabled={busy} onChange={() => toggle(p.id)} />
              <span>{p.name}</span></label>
          ))}
        </div>
      )}
      {error && <div className="notice" role="alert">{error}</div>}
    </div>
  );
}

/** Settings → Models & keys: the person's own provider keys, and their company's. */
export function ModelKeys({ welcome = false }: { welcome?: boolean } = {}) {
  // A CyberNeurova key with credit can unlock CN Security: look again after a change.
  const { refresh, me } = usePlan();
  const [way, setWay] = useState<Way | null>(null);
  const [list, setList] = useState<ModelKeysList | null>(null);
  const [error, setError] = useState('');
  const [editing, setEditing] = useState<ModelKey | 'new' | null>(null);
  const [confirm, setConfirm] = useState<string | null>(null);
  const [testing, setTesting] = useState<string | null>(null);
  const [signedIn, setSignedIn] = useState(false);
  const [syncing, setSyncing] = useState<string | null>(null);

  useEffect(() => { api.modelKeys().then(setList, (e) => setError((e as Error).message)); }, []);
  useEffect(() => { api.me().then((m) => setSignedIn(m.local && !!m.account), () => {}); }, []);
  const sync = async (k: ModelKey) => {
    setSyncing(k.id);
    setError('');
    try { upsert(await api.syncModelKey(k.id)); } catch (e) { setError((e as Error).message); } finally { setSyncing(null); }
  };

  const reload = () => { api.modelKeys().then(setList, () => {}); refresh(); };
  const open = (w: Way) => {
    const same = way === w;
    setWay(same ? null : w);
    setEditing(!same && (w === 'cyberneurova' || w === 'provider' || w === 'custom') ? 'new' : null);
  };
  const close = () => { setEditing(null); setWay(null); };
  const edit = (k: ModelKey) => {
    const p = list?.providers.find((x) => x.id === k.provider);
    setWay(p?.kind === 'cyber_neurova' ? 'cyberneurova' : p?.kind === 'custom' ? 'custom' : 'provider');
    setEditing(k);
  };

  const upsert = (k: ModelKey) => {
    setList((l) => l && { ...l, keys: [...l.keys.filter((x) => x.id !== k.id), k].sort((a, b) => a.created - b.created) });
    close();
    refresh();
  };
  const remove = async (k: ModelKey) => {
    try {
      await api.deleteModelKey(k.id);
      setList((l) => l && { ...l, keys: l.keys.filter((x) => x.id !== k.id) });
      setConfirm(null);
      refresh();
    } catch (e) { setError((e as Error).message); }
  };
  const test = async (k: ModelKey) => {
    setTesting(k.id);
    try { upsert(await api.testModelKey(k.id)); } catch (e) { setError((e as Error).message); } finally { setTesting(null); }
  };

  return (
    <div className="set-section acct">
      {welcome ? <p className="hint">{t('welcome.or')}</p> : <div className="dg-head">
        <div>
          <h3>{t('settings.keysTitle')}</h3>
          <p className="hint">{t('lm.lede')}</p>
        </div>
      </div>}
      {list && !list.enabled && <div className="notice">{withCode(t('settings.keysOff'), 'CN_KEYS_KEY')}</div>}
      {error && <div className="notice" role="alert">{error}</div>}
      {list?.enabled && (
        <div className="lm-ways">
          {([
            ['account', 'user', 'lm.wayAccount', 'lm.wayAccountHint'],
            ['cyberneurova', 'chip', 'lm.wayKey', 'lm.wayKeyHint'],
            ['provider', 'globe', 'lm.wayProvider', 'lm.wayProviderHint'],
            ['custom', 'code', 'lm.wayCustom', 'lm.wayCustomHint'],
            ['local', 'terminal', 'lm.wayLocal', 'lm.wayLocalHint'],
          ] as [Way, IconName, Parameters<typeof t>[0], Parameters<typeof t>[0]][])
            .filter(([w]) => (w !== 'local' || list.local) && (w !== 'account' || (me?.signin_enabled && !welcome)))
            .map(([w, icon, title, hint]) => (
              <button key={w} type="button" className={'lm-way' + (way === w ? ' on' : '')} aria-expanded={way === w} onClick={() => open(w)}>
                <Icon name={icon} size={16} /><span><b>{t(title)}</b><small>{w === 'account' && me?.account ? t('lm.signedIn', { name: me.account.name || me.account.email || '' }) : t(hint)}</small></span>
              </button>
            ))}
        </div>
      )}
      {way === 'account' && (
        <div className="acct-form"><p className="hint">{t(me?.account ? 'lm.accountOn' : 'lm.accountOff')}</p>
          {!me?.account && <div><button type="button" className="btn small" onClick={() => { window.location.href = '/auth/login?next=' + encodeURIComponent('/' + window.location.hash); }}><Icon name="user" size={14} />{t('acct.signIn')}</button></div>}
        </div>
      )}
      {way === 'local' && <LocalModels onChanged={reload} />}
      {list && way && editing !== null && (
        <KeyForm key={way + (editing === 'new' ? '' : editing.id)} list={list} way={way} editing={editing === 'new' ? null : editing} onDone={upsert} onCancel={close} />
      )}
      {list && list.keys.length > 0 && <h4>{t('lm.connected')}</h4>}
      {!list && !error && <SkeletonLines rows={3} label={t('settings.keysLoading')} />}
      {list?.enabled && list.keys.length === 0 && way === null && !me?.account && !welcome && (
        <div className="empty acct-empty"><Icon name="chip" size={22} /><strong>{t('settings.keysEmptyTitle')}</strong>
          {t('lm.empty')}</div>
      )}
      {list && list.keys.length > 0 && (
        <div className="acct-list">
          {list.keys.map((k) => {
            const st = statusOf(k);
            return (
              <div key={k.id} className="acct-row">
                <div className="acct-main">
                  <b>{k.label}{k.owner === 'company' && <span className="mk-badge">{t('settings.keysCompany')}</span>}</b>
                  <span className="hint">{k.provider_name}{k.last4 ? ` · …${k.last4}` : ''} · {t(k.models.length === 1 ? 'settings.keysModelsOne' : 'settings.keysModelsOther', { n: k.models.length })}{k.base_url ? ` · ${k.base_url}` : ''}</span>
                </div>
                <span className={'acct-status ' + st.tone} title={st.text}><span className="dot" />{st.text}</span>
                <span className="hint acct-used">{k.last_used ? t('settings.usedAgo', { ago: ago(k.last_used) }) : t('settings.neverUsed')}</span>
                <div className="acct-btns">
                  <button type="button" className="link-btn" onClick={() => test(k)} disabled={testing === k.id}>{testing === k.id ? t('settings.checking') : t('settings.keysCheck')}</button>
                  {signedIn && k.owner === 'user' && !list.providers.find((p) => p.id === k.provider)?.keyless && (
                    <button type="button" className="link-btn" onClick={() => sync(k)} disabled={syncing === k.id}
                            title={t('settings.keysSyncTitle')}>
                      {syncing === k.id ? t('settings.saving') : k.synced_at ? t('settings.keysSaved', { ago: ago(k.synced_at) }) : t('settings.keysSave')}
                    </button>
                  )}
                  {k.can_manage && list.providers.find((p) => p.id === k.provider)?.kind !== 'local' && <button type="button" className="link-btn" onClick={() => edit(k)}>{t('settings.edit')}</button>}
                  {k.can_manage && (confirm === k.id ? (
                    <>
                      <button type="button" className="link-btn bad-t" onClick={() => remove(k)}>{t('settings.removeNamed', { name: k.label })}</button>
                      <button type="button" className="link-btn" onClick={() => setConfirm(null)}>{t('settings.keep')}</button>
                    </>
                  ) : (
                    <button type="button" className="link-btn" onClick={() => setConfirm(k.id)}>{t('settings.remove')}</button>
                  ))}
                </div>
              </div>
            );
          })}
        </div>
      )}
      {!welcome && <BackupModels />}
      {list?.enabled && list.company?.admin && (
        <CompanyPolicy list={list} onChange={(policy) => setList((l) => l && { ...l, policy })} />
      )}
    </div>
  );
}
