import { useEffect, useState, type FormEvent } from 'react';
import { useStoredState } from '../lib/stored';
import { api } from '../api/client';
import type { BriefInfo, BrowserSession, SavedAccount } from '../api/types';
import { ago } from '../lib/format';
import { t } from '../lib/i18n';
import { Icon } from './Icon';
import { domainOf, targetKind } from './NewProject';
import { SubdomainPicker } from './SubdomainPicker';

const lines = (s: string) => s.split('\n').map((l) => l.trim()).filter(Boolean);
const SHOWN = 8;

function Chips({ items, out }: { items: string[]; out?: boolean }) {
  const [all, setAll] = useState(false);
  const shown = all ? items : items.slice(0, SHOWN);
  return (
    <div className="brief-chips">
      {shown.map((x) => (
        <span key={x} className={'brief-chip mono' + (out ? ' out' : '') + (targetKind(x) === 'note' ? ' note' : '')}>{x}</span>
      ))}
      {!all && items.length > SHOWN && (
        <button type="button" className="link-btn" onClick={() => setAll(true)}>{t('projects.brief.more', { n: items.length - SHOWN })}</button>
      )}
    </div>
  );
}

function hostOf(x: string): string {
  const v = x.trim().replace(/^\*\./, '');
  try { return new URL(v.includes('://') ? v : 'https://' + v).hostname.toLowerCase(); } catch { return v.toLowerCase(); }
}

/** Whether a saved login's site is one of the brief's targets (or under a wildcard). */
function forTargets(a: SavedAccount, targets: string[]): boolean {
  const h = hostOf(a.login_url || a.site);
  return targets.some((t) => {
    const th = hostOf(t);
    return h === th || (t.trim().startsWith('*.') && h.endsWith('.' + th));
  });
}

/** Sign-ins the agents may use on this project's targets: saved logins (the
 * engine fills the password; the model never sees it). */
function TestAccounts({ targets, start }: { targets: string[]; start: string | null }) {
  const [list, setList] = useState<SavedAccount[] | null>(null);
  const [enabled, setEnabled] = useState(true);
  const [open, setOpen] = useState(false);
  const [url, setUrl] = useState('');
  const [user, setUser] = useState('');
  const [pass, setPass] = useState('');
  const [otp, setOtp] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const load = () => api.accounts().then((r) => { setEnabled(r.enabled); setList(r.accounts); }, () => setList([]));
  useEffect(() => { load(); }, []);
  const mine = (list ?? []).filter((a) => forTargets(a, targets));

  const add = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      const host = hostOf(url);
      await api.createAccount({ name: accountName(host, user, (list ?? []).map((a) => a.name)), login_url: url.trim(), username: user.trim(), password: pass, otp_secret: otp.trim() || undefined });
      setPass(''); setOtp(''); setUser(''); setOpen(false);
      await load();
    } catch (err) { setError((err as Error).message); } finally { setBusy(false); }
  };

  if (list === null) return null;
  return (
    <div className="brief-accounts">
      <h3>{t('projects.accounts.title')}</h3>
      {!enabled ? <p className="hint">{t('projects.accounts.off')}</p> : (
        <>
          {mine.length > 0 ? (
            <ul className="brief-acct-list">
              {mine.map((a) => (
                <li key={a.id}><Icon name="user" size={13} /><span className="mono">{a.username}</span>
                  <small className="hint">{hostOf(a.login_url || a.site)}{a.has_otp ? ' · ' + t('projects.accounts.otp') : ''}</small></li>
              ))}
            </ul>
          ) : <p className="hint">{t('projects.accounts.none')}</p>}
          {!open ? (
            <button type="button" className="link-btn" onClick={() => { setUrl(start ?? ''); setOpen(true); }}><Icon name="plus" size={13} />{t('projects.accounts.add')}</button>
          ) : (
            <form className="brief-acct-form" onSubmit={add} autoComplete="off">
              <label className="field"><span>{t('projects.accounts.url')}</span>
                <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://app.example.com/login" required spellCheck={false} /></label>
              <div className="brief-acct-row">
                <label className="field"><span>{t('projects.accounts.user')}</span>
                  <input value={user} onChange={(e) => setUser(e.target.value)} required spellCheck={false} autoComplete="off" /></label>
                <label className="field"><span>{t('projects.accounts.password')}</span>
                  <input value={pass} onChange={(e) => setPass(e.target.value)} type="password" required autoComplete="new-password" /></label>
              </div>
              <label className="field"><span>{t('projects.accounts.otpSecret')} <small>{t('projects.np.optional')}</small></span>
                <input value={otp} onChange={(e) => setOtp(e.target.value)} spellCheck={false} autoComplete="off" placeholder="JBSWY3DPEHPK3PXP" /></label>
              <p className="hint">{t('projects.accounts.note')}</p>
              {error && <div className="notice" role="alert">{error}</div>}
              <div className="np-actions"><span className="spacer" />
                <button type="button" className="btn outline small" onClick={() => setOpen(false)} disabled={busy}>{t('findings.cancel')}</button>
                <button type="submit" className="btn small" disabled={busy}>{busy ? t('projects.brief.saving') : t('projects.accounts.save')}</button>
              </div>
            </form>
          )}
        </>
      )}
    </div>
  );
}

/** Browser sessions the project keeps: each in-scope site the agents signed
 * in to, so the next session starts signed in. Forget one or all. */
function BrowserSessions({ project }: { project: string }) {
  const [list, setList] = useState<BrowserSession[] | null>(null);
  const [days, setDays] = useState(30);
  const [enabled, setEnabled] = useState(true);
  const [error, setError] = useState('');
  const load = () => api.browserSessions(project).then((r) => { setEnabled(r.enabled); setDays(r.days); setList(r.sessions); }, () => setList([]));
  useEffect(() => { load(); }, [project]); // eslint-disable-line react-hooks/exhaustive-deps
  const forget = async (origin?: string) => {
    setError('');
    try { await api.forgetBrowserSessions(project, origin); await load(); } catch (e) { setError((e as Error).message); }
  };
  if (list === null || !enabled) return null;
  return (
    <div className="brief-accounts brief-sessions">
      <h3>{t('projects.sessions.title')}</h3>
      {list.length === 0 ? <p className="hint">{t('projects.sessions.none', { days })}</p> : (
        <>
          <ul className="brief-acct-list">
            {list.map((s) => (
              <li key={s.origin}><Icon name="globe" size={13} /><span className="mono">{s.site}</span>
                <small className="hint">{t('projects.sessions.meta', { cookies: s.cookies, ago: ago(s.saved) })}</small>
                <button type="button" className="link-btn" onClick={() => forget(s.origin)}>{t('projects.sessions.forget')}</button></li>
            ))}
          </ul>
          <p className="hint">{t('projects.sessions.note', { days })}
            {list.length > 1 && <> <button type="button" className="link-btn" onClick={() => forget()}>{t('projects.sessions.forgetAll')}</button></>}</p>
        </>
      )}
      {error && <div className="notice" role="alert">{error}</div>}
    </div>
  );
}

/** The project's brief: what may be tested, what must not be touched, and the
 * instructions every session's agents read. Editable in place. */
/** A saved login's name, as the server takes it (1–40 of a-z, 0-9, - and _):
 * the site and the user, e.g. "shop-test-admin", made unique among `taken`.
 * It used to be "host · user", which the server always refused. */
export function accountName(host: string, user: string, taken: string[]): string {
  const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/-+/g, '-').replace(/^-|-$/g, '');
  const who = slug(user.trim().split('@')[0]) || 'user';
  let base = slug(`${host}-${who}`).slice(0, 36).replace(/-$/, '') || 'account';
  if (!/^[a-z0-9_-]{1,40}$/.test(base)) base = 'account';
  let name = base;
  for (let n = 2; taken.includes(name) && n < 100; n++) name = `${base}-${n}`;
  return name;
}

type Depth = 'passive' | 'evidence' | 'full';
interface BriefDraft { targets: string; out: string; instructions: string; depth: Depth }
const DEPTHS: Depth[] = ['passive', 'evidence', 'full'];

export function BriefCard({ project, info, onSaved }: { project: string; info: BriefInfo; onSaved: (b: BriefInfo) => void }) {
  const b = info.brief;
  const empty = b.targets.length === 0 && !b.program;
  // Unsaved edits stay (across pages and reloads) until saved or cancelled.
  const [draftEdit, setDraftEdit] = useStoredState<BriefDraft | null>(`cn.brief.${project}`, null, (v) => !v);
  const editing = draftEdit !== null;
  const targets = draftEdit?.targets ?? '';
  const out = draftEdit?.out ?? '';
  const instructions = draftEdit?.instructions ?? '';
  const depth = draftEdit?.depth ?? 'evidence';
  const change = (part: Partial<BriefDraft>) => setDraftEdit((d) => (d ? { ...d, ...part } : d));
  const setTargets = (v: string) => change({ targets: v });
  const setOut = (v: string) => change({ out: v });
  const setInstructions = (v: string) => change({ instructions: v });
  const setDepth = (v: Depth) => change({ depth: v });
  const setEditing = (on: boolean) => { if (!on) setDraftEdit(null); };
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const edit = () => {
    setDraftEdit({ targets: b.targets.join('\n'), out: b.out_of_scope.join('\n'), instructions: b.instructions, depth: b.depth ?? 'evidence' });
    setError('');
  };
  const save = async (e: FormEvent) => {
    e.preventDefault();
    if (lines(targets).length === 0) return setError(t('projects.np.errTargets'));
    setBusy(true);
    try {
      onSaved(await api.saveBrief(project, { targets: lines(targets), out_of_scope: lines(out), instructions: instructions.trim(), depth }));
      setEditing(false);
    } catch (err) { setError((err as Error).message); } finally { setBusy(false); }
  };

  if (editing) {
    return (
      <form className="card brief" onSubmit={save}>
        <div className="brief-head"><h2><Icon name="target" size={15} />{t('projects.brief.title')}</h2></div>
        <label className="field"><span>{t('projects.np.targets')}</span>
          <textarea rows={4} value={targets} onChange={(e) => setTargets(e.target.value)} spellCheck={false} /></label>
        {(() => {
          const rows = targets.split('\n').map((x) => x.trim()).filter(Boolean);
          const d = rows.map(domainOf).find(Boolean);
          return d ? <SubdomainPicker domain={d} project={project} already={rows} onAdd={(names) => setTargets([...rows, ...names].join('\n'))} /> : null;
        })()}
        <label className="field"><span>{t('projects.np.out')}</span>
          <textarea rows={2} value={out} onChange={(e) => setOut(e.target.value)} spellCheck={false} /></label>
        <label className="field"><span>{t('projects.np.instructions')}</span>
          <textarea rows={4} value={instructions} className="prose" onChange={(e) => setInstructions(e.target.value)} placeholder={t('projects.np.instructionsPh')} />
          <small className="hint">{t('projects.np.instructionsHint')}</small></label>
        <fieldset className="field depth-pick">
          <legend>{t('projects.depth.title')}</legend>
          {DEPTHS.map((d) => (
            <label key={d} className={'depth-opt' + (depth === d ? ' on' : '')}>
              <input type="radio" name="depth" value={d} checked={depth === d} onChange={() => setDepth(d)} />
              <span><b>{t(`projects.depth.${d}`)}</b><small className="hint">{t(`projects.depth.${d}Hint`)}</small></span>
            </label>
          ))}
        </fieldset>
        {error && <div className="notice" role="alert">{error}</div>}
        <div className="np-actions">
          <span className="spacer" />
          <button type="button" className="btn outline small" onClick={() => setEditing(false)} disabled={busy}>{t('findings.cancel')}</button>
          <button type="submit" className="btn small" disabled={busy}>{busy ? t('projects.brief.saving') : t('projects.brief.save')}</button>
        </div>
      </form>
    );
  }

  if (empty) {
    return (
      <div className="card brief brief-empty">
        <Icon name="target" size={16} />
        <span><b>{t('projects.brief.emptyTitle')}</b><small className="hint">{t('projects.brief.emptyHint')}</small></span>
        <button type="button" className="btn outline small" onClick={edit}>{t('projects.brief.add')}</button>
      </div>
    );
  }

  return (
    <section className="card brief">
      <div className="brief-head">
        <h2><Icon name="target" size={15} />{t('projects.brief.title')}</h2>
        {b.program && (
          <a className="pg-tag brief-prog" href={`#/programs/${encodeURIComponent(b.program.platform)}/${encodeURIComponent(b.program.handle)}`}>
            <Icon name="flag" size={11} />{b.program.name}</a>
        )}
        <span className="spacer" />
        <button type="button" className="link-btn" onClick={edit}><Icon name="settings" size={13} />{t('projects.brief.edit')}</button>
      </div>
      <div className="brief-grid">
        <div><h3>{t('projects.brief.inScope', { n: b.targets.length })}</h3><Chips items={b.targets} /></div>
        {b.out_of_scope.length > 0 && <div><h3>{t('projects.brief.outScope', { n: b.out_of_scope.length })}</h3><Chips items={b.out_of_scope} out /></div>}
        <div><h3>{t('projects.depth.title')}</h3><p className="hint">{t(`projects.depth.${b.depth ?? 'evidence'}`)}: {t(`projects.depth.${b.depth ?? 'evidence'}Hint`)}</p></div>
      </div>
      {b.instructions && (
        <div className="brief-instr"><h3>{t('projects.np.instructions')}</h3><p>{b.instructions}</p></div>
      )}
      <TestAccounts targets={b.targets} start={info.target} />
      <BrowserSessions project={project} />
      <p className="hint brief-note">{t('projects.brief.note')}</p>
    </section>
  );
}
