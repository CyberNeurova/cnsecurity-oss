import { useEffect, useState, type ReactNode } from 'react';
import type { RunModeId, Session } from '../../api/types';
import { duration, pretty, targetLabel } from '../../lib/format';
import { locale, t } from '../../lib/i18n';
import { RUN_MODES, runModeLabel } from '../../lib/modes';
import { PHASES, type MissionState } from '../../state/mission';
import { Icon, type IconName } from '../Icon';
import { Picker } from '../Picker';

type CardId = 'plan' | 'context' | 'engagement' | 'run';
const FOLD_KEY = 'cn.sessionCards';
/** Context use at or above this share of the window is a warning. */
const HOT = 0.85;

function useFolds() {
  const [folded, setFolded] = useState<Record<string, boolean>>(() => {
    try { return JSON.parse(localStorage.getItem(FOLD_KEY) ?? '{}'); } catch { return {}; }
  });
  const toggle = (id: CardId) => setFolded((f) => {
    const next = { ...f, [id]: !f[id] };
    try { localStorage.setItem(FOLD_KEY, JSON.stringify(next)); } catch { /* private mode */ }
    return next;
  });
  const unfold = (id: CardId) => setFolded((f) => (f[id] ? { ...f, [id]: false } : f));
  return [folded, toggle, unfold] as const;
}

function Card({ id, icon, title, summary, folded, onToggle, hot, children }: {
  id: CardId; icon: IconName; title: string; summary: ReactNode; folded: boolean; onToggle: (id: CardId) => void;
  hot?: boolean; children: ReactNode;
}) {
  return (
    <section className={'sp-card' + (hot ? ' hot' : '')}>
      <button type="button" className="sp-card-head" aria-expanded={!folded} onClick={() => onToggle(id)}>
        <Icon name={icon} size={14} />
        <b>{title}</b>
        <span className="sp-sum">{summary}</span>
        <Icon name={folded ? 'chevron' : 'down'} size={13} />
      </button>
      {!folded && <div className="sp-card-body">{children}</div>}
    </section>
  );
}

const k = (n: number) => (n >= 1000 ? `${Math.round(n / 1000)}K` : String(n));

/** The session pane: the plan, the context in use, the engagement and the run's numbers. */
export function SessionPane({ session, modeTitle, state, running, startedAt, onRunMode, focus }: {
  session: Session;
  modeTitle: string;
  state: MissionState | undefined;
  running: boolean;
  /** When the shown run started (Unix seconds). */
  startedAt: number | null;
  /** Change what waits for approval in this session. */
  onRunMode: (mode: RunModeId) => Promise<void>;
  /** Asked from elsewhere ("Approvals…" in the session menu): open that card
   * and put the keyboard on its setting. `at` makes a repeat ask count. */
  focus?: { card: 'engagement'; at: number } | null;
}) {
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState('');
  const runMode = (session.run_mode || 'autonomous') as RunModeId;
  const changeRunMode = async (m: RunModeId) => {
    setSaving(true);
    setSaveError('');
    try { await onRunMode(m); } catch (e) { setSaveError((e as Error).message); } finally { setSaving(false); }
  };
  const [folded, toggle, unfold] = useFolds();
  useEffect(() => {
    if (!focus) return;
    unfold(focus.card);
    // After the card has opened: show the setting and put the keyboard on it.
    const t = setTimeout(() => {
      const el = document.getElementById('sp-run-mode');
      el?.scrollIntoView({ block: 'nearest' });
      el?.focus();
    }, 50);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focus?.at]);
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    if (!running) return;
    const t = window.setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => window.clearInterval(t);
  }, [running]);
  const elapsed = running && startedAt ? Math.max(0, now - startedAt) : null;
  const s = state;
  const total = s ? Math.max(s.total, s.goals.length) : 0;
  const done = s?.goals.filter((g) => g.status === 'ok').length ?? 0;
  const failedGoals = s?.goals.filter((g) => g.status === 'bad').length ?? 0;
  const failedActions = s?.actions.filter((a) => a.state === 'bad').length ?? 0;
  const used = s?.context ?? 0;
  const win = s?.window ?? 0;
  const share = win > 0 ? Math.min(1, used / win) : 0;
  const hot = share >= HOT;

  const planSummary = total
    ? t('session.planDone', { done, total }) + (failedGoals ? ` · ${t('session.nFailed', { n: failedGoals })}` : '')
    : running ? t('session.workingItOut') : t('session.noPlan');
  const contextSummary = used
    ? win ? t('session.ctxOf', { used: k(used), win: k(win), pct: Math.round(share * 100) }) : t('session.ctxTokens', { n: k(used) })
    : '—';

  return (
    <div className="session-pane">
      <Card id="plan" icon="goal" title={t('session.plan')} summary={planSummary} folded={!!folded.plan} onToggle={toggle}>
        {s && (
          <ol className="sp-stages" aria-label={t('session.stages')}>
            {PHASES.map((p) => (
              <li key={p} className={s.phase === p && !s.outcome ? 'cur' : s.seen.has(p) ? 'seen' : ''}>{pretty(p)}</li>
            ))}
          </ol>
        )}
        <ol className="plan-list">
          {(!s || s.goals.length === 0) && <li className="hint">{running ? t('session.workingOutPlan') : t('session.noPlanRecorded')}</li>}
          {s?.goals.map((g, i) => (
            <li key={i} className={'goal ' + g.status}>
              <Icon name={g.status === 'run' ? 'wait' : g.status === 'ok' ? 'ok' : g.status === 'bad' ? 'bad' : 'clock'} size={13} spin={g.status === 'run'} />
              <div>
                <span>{g.title}</span>
                {g.tasks.length > 0 && (
                  <ul className="tasks">
                    {g.tasks.map((t) => (
                      <li key={t.id} className={t.state}>
                        <Icon name={t.state === 'run' ? 'wait' : t.state === 'ok' ? 'ok' : 'bad'} size={11} spin={t.state === 'run'} />{t.title}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </li>
          ))}
          {s && Array.from({ length: Math.max(0, total - s.goals.length) }, (_, i) => (
            <li key={'p' + i} className="goal wait"><Icon name="clock" size={13} /><span className="hint">{t('session.goalNotStarted', { n: s.goals.length + i + 1 })}</span></li>
          ))}
        </ol>
      </Card>

      <Card id="context" icon="chip" title={t('session.context')} summary={contextSummary} folded={!!folded.context} onToggle={toggle} hot={hot}>
        {used ? (
          <>
            {win > 0 && <div className="sp-meter" role="meter" aria-valuemin={0} aria-valuemax={win} aria-valuenow={used} aria-label={t('session.contextInUse')}><i style={{ width: `${share * 100}%` }} /></div>}
            <p className="sp-note">
              {win > 0
                ? t('session.ctxUsingOf', { used: used.toLocaleString(locale()), win: win.toLocaleString(locale()) })
                : t('session.ctxUsing', { used: used.toLocaleString(locale()) })}
              {' '}{hot ? t('session.ctxHot') : t('session.ctxCool')}
            </p>
          </>
        ) : <p className="sp-note">{t('session.ctxEmpty')}</p>}
      </Card>

      <Card id="engagement" icon="target" title={t('session.engagement')} summary={`${modeTitle || t('session.sessionWord')} · ${runModeLabel(runMode)}`} folded={!!folded.engagement} onToggle={toggle}>
        <dl className="sp-facts">
          <dt>{t('session.mode')}</dt><dd>{modeTitle || '—'}</dd>
          {session.profile && <><dt>{t('session.focus')}</dt><dd>{pretty(session.profile)}</dd></>}
          <dt>{t('session.target')}</dt><dd className="mono">{targetLabel(session.target)}</dd>
          <dt>{t('session.scope')}</dt><dd>{session.scope}</dd>
        </dl>
        <div className="sp-setting">
          <label htmlFor="sp-run-mode">{t('session.approvals')}</label>
          <Picker id="sp-run-mode" name={t('session.approvals')} field icon="shield" value={runMode} disabled={saving} align="end"
                  options={RUN_MODES.map((m) => ({ value: m.id, label: m.label, hint: m.hint }))}
                  onChange={(v) => changeRunMode(v as RunModeId)} />
          <p className={saveError ? 'hint bad-t' : 'hint'}>
            {saveError || (running
              ? t('session.appliesNow')
              : RUN_MODES.find((m) => m.id === runMode)?.hint + '.')}
          </p>
        </div>
      </Card>

      <Card id="run" icon="activity" title={t('session.run')} summary={s ? t('session.nActions', { n: s.actions.length }) + (failedActions ? ` · ${t('session.nFailed', { n: failedActions })}` : '') : '—'}
            folded={!!folded.run} onToggle={toggle}>
        <dl className="sp-facts">
          <dt>{t('session.actions')}</dt><dd>{s?.actions.length ?? 0}{failedActions ? <span className="bad-t"> · {t('session.nFailed', { n: failedActions })}</span> : null}</dd>
          <dt>{t('session.recoveries')}</dt><dd>{s?.recoveries ?? 0}</dd>
          <dt>{t('session.stepsLabel')}</dt><dd>{s?.iteration ?? 0}</dd>
          {elapsed !== null && <><dt>{t('session.runningFor')}</dt><dd>{duration(elapsed * 1000) || '0s'}</dd></>}
        </dl>
      </Card>
    </div>
  );
}
