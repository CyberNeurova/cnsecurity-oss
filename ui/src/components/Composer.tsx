import { useEffect, useLayoutEffect, useRef, useState, type FormEvent } from 'react';
import { useStoredState } from '../lib/stored';
import { uiScale } from '../lib/scale';
import type { ModeId, ModeInfo, Profile, RunModeId, StartSessionRequest } from '../api/types';
import { pretty } from '../lib/format';
import { enterKey } from '../lib/keys';
import { t } from '../lib/i18n';
import { paths } from '../lib/routes';
import { MODE_ICON, RUN_MODES } from '../lib/modes';
import { Icon } from './Icon';
import { ModelSelect } from './ModelSelect';
import { Picker, type PickerOption } from './Picker';

/** Start a session: what to do in plain words, the target, and its scope. */
export function Composer({ modes, profiles, defaults, briefTargets, initialMode, initialProfile, onStart, draftKey }: {
  modes: ModeInfo[];
  profiles: Profile[];
  defaults: { target: string; scope: string };
  /** The project's in-scope addresses: the scope comes from its brief, and the
   * person only picks where to start. */
  briefTargets?: string[];
  initialMode?: ModeId;
  initialProfile?: string;
  onStart: (req: StartSessionRequest) => Promise<void>;
  /** Where this box's unsent text is kept (the project's name). */
  draftKey?: string;
}) {
  // Unsent text stays until it is sent or cleared.
  const [ask, setAsk] = useStoredState(`cn.draft.new.${draftKey ?? ''}`, '', (v) => !v);
  const [target, setTarget] = useState(defaults.target);
  const [scope, setScope] = useState(defaults.scope);
  const [showOptions, setShowOptions] = useState(false);
  const [mode, setMode] = useState<ModeId | null>(initialMode ?? null);
  const [profile, setProfile] = useState<string | null>(null);
  const [runMode, setRunMode] = useState<RunModeId>('autonomous');
  const [time, setTime] = useState('');
  const [model, setModel] = useState<string | null>(null);
  const [modelLabel, setModelLabel] = useState('');
  const [authorized, setAuthorized] = useState(false);
  // The scope box grows with what's in it (a program's scope is a list), up to
  // about ten lines, then scrolls.
  const scopeBox = useRef<HTMLTextAreaElement>(null);
  useLayoutEffect(() => {
    const el = scopeBox.current;
    if (!el) return;
    el.style.height = 'auto';
    el.style.height = Math.min(el.scrollHeight + 2, 240 * uiScale()) + 'px';
  }, [scope]);
  const [error, setError] = useState('');
  // A refusal is about what was sent: it goes when that changes.
  useEffect(() => { setError(''); }, [target, scope]);
  const [busy, setBusy] = useState(false);
  const [ownScope, setOwnScope] = useState(false);
  const fromBrief = !!briefTargets?.length && !ownScope;

  // The project's brief (or its last session) arrives after the first paint,
  // and again when the brief is edited: it replaces what the boxes hold.
  useEffect(() => {
    if (defaults.target) setTarget(defaults.target);
    if (defaults.scope) setScope(defaults.scope);
  }, [defaults.target, defaults.scope]);

  useEffect(() => { if (initialProfile) setProfile((p) => p ?? initialProfile); }, [initialProfile]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!target.trim()) return setError(t('projects.errTarget'));
    // "https://a.testhttps://a.test": typed into a box that already had the address.
    if (/^[a-z][a-z0-9+.-]*:\/\/[^\s?#]*[a-z][a-z0-9+.-]*:\/\//i.test(target.trim())) {
      return setError(t('projects.errTwoAddresses'));
    }
    if (!scope.trim()) return setError(t('projects.errScope'));
    if (time && !(Number(time) >= 60 && Number(time) <= 86400)) return setError(t('projects.errTime'));
    if (!authorized) return setError(t('projects.errAuthorized'));
    setError('');
    setBusy(true);
    try {
      await onStart({
        request: ask.trim(), target: target.trim(), scope: scope.trim(), mode, profile, run_mode: runMode,
        time_limit_secs: time ? Number(time) : null, model,
      });
      setAsk('');
      setAuthorized(false);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };


  const modeOptions: PickerOption<ModeId | null>[] = [
    { value: null, label: t('projects.auto'), hint: t('projects.autoModeHint'), icon: 'goal' },
    ...modes.map((m) => ({ value: m.id, label: m.title, hint: m.summary, icon: MODE_ICON[m.id] ?? 'goal' })),
  ];
  const focusOptions: PickerOption<string | null>[] = [
    { value: null, label: t('projects.auto'), hint: t('projects.autoFocusHint') },
    ...profiles.map((p) => ({
      value: p.name, label: p.display_name || pretty(p.name),
      hint: p.domains.length ? t('projects.focusFor', { domains: p.domains.map(pretty).join(', ').toLowerCase() }) : undefined,
    })),
  ];
  const approvalOptions: PickerOption<RunModeId>[] = RUN_MODES.map((m) => ({ value: m.id, label: m.label, hint: m.hint }));
  const limits = [time ? t('projects.minutes', { n: Math.round(Number(time) / 60) }) : '', model ? modelLabel : ''].filter(Boolean).join(' · ');

  return (
    <form onSubmit={submit} noValidate className={mode ? 'mode-' + mode : undefined}>
      <div className="composer">
        <textarea className="ask" value={ask} onChange={(e) => setAsk(e.target.value)} aria-label={t('projects.whatToTest')}
                  onKeyDown={(e) => { const form = e.currentTarget.form; enterKey(e, () => form?.requestSubmit(), setAsk); }}
                  placeholder={t('projects.askPlaceholder')} />
        {fromBrief ? (
          <div className="composer-brief">
            <Picker name={t('projects.brief.startAt')} icon="target" value={target}
                    options={briefTargets!.map((x) => ({ value: x.startsWith('*.') ? 'https://' + x.slice(2) : x, label: x }))} onChange={setTarget} />
            <span className="hint">{t('projects.brief.scopeFrom')}</span>
            <button type="button" className="link-btn" onClick={() => setOwnScope(true)}>{t('projects.brief.ownScope')}</button>
          </div>
        ) : (
        <div className="composer-fields">
          <label className="cf">
            <span>{t('projects.target')}</span>
            <input value={target} onChange={(e) => setTarget(e.target.value)} placeholder={t('projects.targetPh')}
                   autoComplete="off" spellCheck={false} />
          </label>
          <label className="cf">
            <span>{t('projects.scope')}</span>
            {/* A text area: a program's scope is a list, and a one-line box
                would drop its line breaks. Grows with what's in it. */}
            <textarea className="cf-scope" ref={scopeBox} value={scope} onChange={(e) => setScope(e.target.value)} rows={1}
                      placeholder={t('projects.scopePh')} />
          </label>
        </div>
        )}
        {showOptions && (
          <div className="composer-fields composer-limits">
            <label className="cf">
              <span>{t('projects.timeLimit')}</span>
              <input type="number" min={60} max={86400} inputMode="numeric" placeholder={t('projects.timePh')} value={time} onChange={(e) => setTime(e.target.value)} />
            </label>
            <ModelSelect value={model} onChange={(v, label) => { setModel(v); setModelLabel(label); }} />
          </div>
        )}
        <div className="composer-foot">
          <div className="composer-pickers">
            <Picker name={t('projects.mode')} value={mode} options={modeOptions} onChange={setMode} />
            {profiles.length > 0 && <Picker name={t('projects.focus')} icon="target" value={profile} options={focusOptions} onChange={setProfile} />}
            <Picker name={t('projects.approvals')} icon="shield" value={runMode} options={approvalOptions} onChange={setRunMode} />
            <button type="button" className={'picker-btn' + (limits ? '' : ' bare')} aria-expanded={showOptions}
                    aria-label={t('projects.timeAndModelLabel')} title={t('projects.timeAndModelLabel')} onClick={() => setShowOptions((v) => !v)}>
              <Icon name="sliders" size={14} />{limits ? <span className="v">{limits}</span> : <span className="k">{t('projects.timeAndModel')}</span>}
            </button>
          </div>
          <span className="spacer" />
          <label className="check auth-check">
            <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
            <span>{t('projects.imAuthorized')}</span>
          </label>
          <button className="btn start-btn" type="submit" disabled={busy}>{busy ? t('projects.starting') : t('projects.start')}<Icon name="arrow" size={15} /></button>
        </div>
      </div>
      {error && <div className="notice" role="alert" style={{ marginTop: '0.75rem' }}>{error}
        {/target slot/i.test(error) && <> <a href={paths.targets()}>{t('projects.openTargets')}</a></>}
      </div>}
    </form>
  );
}
