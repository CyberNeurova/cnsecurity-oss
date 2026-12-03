import { useMemo, useState, type FormEvent } from 'react';
import { api } from '../api/client';
import { t } from '../lib/i18n';
import { go, paths } from '../lib/routes';
import { Icon, type IconName } from './Icon';
import { SubdomainPicker } from './SubdomainPicker';
import { ImportCode } from './ImportCode';

type Kind = 'targets' | 'code';

/** A safe folder name from what the person typed: one plain path part (the
 * server checks it again), lowercase words joined by '-'. */
/** The domain in a target line ("https://www.shop.test/x" → "shop.test"),
 * or null for an address, a range or a note. */
export function domainOf(line: string): string | null {
  const t = line.trim();
  if (!t) return null;
  try {
    const h = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(t) ? t : 'https://' + t).hostname.toLowerCase().replace(/^\*\./, '').replace(/^www\./, '');
    return h.includes('.') && !/^\d+(\.\d+){3}$/.test(h) && /^[a-z0-9.-]+$/.test(h) ? h : null;
  } catch { return null; }
}

export function folderName(name: string): string {
  // A web address names its host: "https://cyberneurova.ai/" → "cyberneurova.ai"
  // (it became "https-cyberneurova.ai").
  const asUrl = /^[a-z][a-z0-9+.-]*:\/\//i.test(name.trim()) ? (() => { try { return new URL(name.trim()).hostname; } catch { return null; } })() : null;
  return (asUrl ?? name)
    .normalize('NFKD').replace(/[̀-ͯ]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/\.{2,}/g, '.')
    .replace(/-{2,}/g, '-')
    .replace(/^[-._]+|[-._]+$/g, '')
    .slice(0, 64)
    .replace(/[-._]+$/g, '');
}

type TargetKind = 'url' | 'wildcard' | 'ip' | 'range' | 'host' | 'note';

/** What a line of the targets box is, as the scope guard will read it. */
export function targetKind(line: string): TargetKind {
  const s = line.trim();
  const ip = /^(\d{1,3}\.){3}\d{1,3}$/;
  if (/^https?:\/\/[^\s/]+/i.test(s)) return /^https?:\/\/\*\./i.test(s) ? 'wildcard' : 'url';
  if (/^\*\.[a-z0-9.-]+\.[a-z]{2,}$/i.test(s)) return 'wildcard';
  if (ip.test(s)) return 'ip';
  if (/^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/.test(s)) return 'range';
  const [a, b] = s.split('-');
  if (b && ip.test(a.trim()) && ip.test(b.trim())) return 'range';
  if (/^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}(:\d+)?(\/\S*)?$/i.test(s)) return 'host';
  return 'note';
}

const KIND_ICON: Record<TargetKind, IconName> = { url: 'globe', wildcard: 'globe', ip: 'server', range: 'server', host: 'server', note: 'note' };
const lines = (s: string) => s.split('\n').map((l) => l.trim().replace(/^- /, '')).filter(Boolean);

/** The lines of a targets box, each with what it was read as. */
function Parsed({ text }: { text: string }) {
  const items = lines(text);
  if (items.length === 0) return null;
  return (
    <ul className="np-parsed" aria-label={t('projects.np.readAs')}>
      {items.slice(0, 40).map((l, i) => {
        const k = targetKind(l);
        return (
          <li key={i} className={k === 'note' ? 'note' : undefined} title={k === 'note' ? t('projects.np.kindNoteHint') : undefined}>
            <Icon name={KIND_ICON[k]} size={12} /><span className="mono">{l}</span><small>{t(`projects.np.kind.${k}` as Parameters<typeof t>[0])}</small>
          </li>
        );
      })}
      {items.length > 40 && <li className="more">+{items.length - 40}</li>}
    </ul>
  );
}

/** Make a project in two steps: what it is and its name, then what may be
 * tested and how. The first project starts here too. */
export function NewProject({ first, onCreated }: { first: boolean; onCreated: (name: string) => void }) {
  const [step, setStep] = useState<1 | 2>(1);
  const [kind, setKind] = useState<Kind>('targets');
  const [name, setName] = useState('');
  const [targets, setTargets] = useState('');
  const [out, setOut] = useState('');
  const [instructions, setInstructions] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const folder = useMemo(() => folderName(name), [name]);

  const next = (e: FormEvent) => {
    e.preventDefault();
    if (!folder) return setError(t('projects.np.errName'));
    setError('');
    // A name that is a site's address or a domain is the first target too.
    if (!targets.trim() && domainOf(name)) setTargets(/^[a-z]+:\/\//i.test(name.trim()) ? name.trim() : 'https://' + domainOf(name));
    setStep(2);
  };

  const create = async (e: FormEvent) => {
    e.preventDefault();
    const list = lines(targets);
    if (list.length === 0) return setError(t('projects.np.errTargets'));
    if (!list.some((l) => targetKind(l) !== 'note')) return setError(t('projects.np.errNoAddress'));
    if (!authorized) return setError(t('projects.errAuthorized'));
    setError('');
    setBusy(true);
    try {
      const p = await api.createProject(folder, { brief: { targets: list, out_of_scope: lines(out), instructions: instructions.trim() } });
      onCreated(p.name);
    } catch (err) { setError((err as Error).message); } finally { setBusy(false); }
  };

  const choice = (k: Kind | 'program', icon: IconName, title: string, hint: string) => (
    <button type="button" role="radio" aria-checked={k === kind} className="np-choice"
            onClick={() => { if (k === 'program') go(paths.programs()); else setKind(k); }}>
      <span className="mode-ic"><Icon name={icon} size={18} /></span>
      <span><b>{title}</b><small>{hint}</small></span>
      {k === 'program' && <Icon name="arrow" size={14} />}
    </button>
  );

  return (
    <div className="narrow np">
      <p className="eyebrow">{first ? t('projects.np.welcome') : t('projects.np.eyebrow')}</p>
      <h1>{first ? t('projects.np.firstTitle') : t('projects.np.title')}</h1>
      <p className="lede">{t('projects.np.lede')}</p>

      <ol className="np-steps" aria-label={t('projects.np.stepsLabel')}>
        <li aria-current={step === 1 ? 'step' : undefined} className={step > 1 ? 'done' : undefined}>
          <span>{step > 1 ? <Icon name="ok" size={12} /> : 1}</span>{t('projects.np.step1')}</li>
        <li aria-current={step === 2 ? 'step' : undefined}><span>2</span>{kind === 'code' ? t('projects.np.step2code') : t('projects.np.step2')}</li>
      </ol>

      {step === 1 && (
        <div className="card np-card">
          <h2>{t('projects.np.whatKind')}</h2>
          <div className="np-choices" role="radiogroup" aria-label={t('projects.np.whatKind')}>
            {choice('targets', 'target', t('projects.np.kindTargets'), t('projects.np.kindTargetsHint'))}
            {choice('code', 'code', t('projects.np.kindCode'), t('projects.np.kindCodeHint'))}
            {choice('program', 'flag', t('projects.np.kindProgram'), t('projects.np.kindProgramHint'))}
          </div>
          {kind === 'targets' && (
            <form className="np-form" onSubmit={next}>
              <label className="field">
                <span>{t('projects.np.name')}</span>
                <input value={name} onChange={(e) => setName(e.target.value)} placeholder={t('projects.np.namePh')} autoFocus
                       autoComplete="off" spellCheck={false} maxLength={80} />
              </label>
              <p className="hint np-folder">
                <Icon name="folder" size={13} />
                {folder ? <>{t('projects.np.folderIs')} <code>{folder}</code></> : t('projects.np.folderHint')}
              </p>
              {error && <div className="notice" role="alert">{error}</div>}
              <div className="np-actions"><span className="spacer" />
                <button className="btn" type="submit">{t('projects.np.next')}<Icon name="arrow" size={15} /></button>
              </div>
            </form>
          )}
          {kind === 'code' && <ImportCode onImported={onCreated} />}
        </div>
      )}

      {step === 2 && (
        <form className="card np-card" onSubmit={create} noValidate>
          <h2>{t('projects.np.targetsTitle', { name: folder })}</h2>
          <label className="field">
            <span>{t('projects.np.targets')}</span>
            <textarea rows={4} value={targets} onChange={(e) => setTargets(e.target.value)} placeholder={t('projects.np.targetsPh')}
                      spellCheck={false} autoFocus />
          </label>
          <Parsed text={targets} />
          {(() => {
            const d = lines(targets).map(domainOf).find(Boolean);
            return d ? <SubdomainPicker domain={d} auto already={lines(targets)}
                                        onAdd={(names) => setTargets((x) => [...lines(x), ...names].join('\n'))} /> : null;
          })()}
          <label className="field">
            <span>{t('projects.np.out')} <small className="hint">{t('projects.np.optional')}</small></span>
            <textarea rows={2} value={out} onChange={(e) => setOut(e.target.value)} placeholder={t('projects.np.outPh')} spellCheck={false} />
          </label>
          <label className="field">
            <span>{t('projects.np.instructions')} <small className="hint">{t('projects.np.optional')}</small></span>
            <textarea rows={4} value={instructions} className="prose" onChange={(e) => setInstructions(e.target.value)} placeholder={t('projects.np.instructionsPh')} />
            <small className="hint">{t('projects.np.instructionsHint')}</small>
          </label>
          <label className="check">
            <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
            <span>{t('projects.np.authorized')}</span>
          </label>
          {error && <div className="notice" role="alert">{error}</div>}
          <div className="np-actions">
            <button type="button" className="btn outline" onClick={() => { setError(''); setStep(1); }}><Icon name="back" size={15} />{t('projects.np.back')}</button>
            <span className="spacer" />
            <button className="btn" type="submit" disabled={busy}>{busy ? t('projects.creating') : t('projects.createProject')}<Icon name="arrow" size={15} /></button>
          </div>
        </form>
      )}
    </div>
  );
}
