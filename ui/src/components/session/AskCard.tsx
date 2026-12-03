import { useState, type FormEvent } from 'react';
import type { CardAnswer } from '../../api/types';
import type { Ask } from '../../state/mission';
import { t } from '../../lib/i18n';
import { Icon } from '../Icon';

function endedText(a: Ask): string {
  switch (a.outcome) {
    case 'timeout': return a.kind === 'approval' ? t('session.askTimeoutApproval') : t('session.askTimeoutQuestion');
    case 'allow': return t('session.askApprovedOnce');
    case 'allow_always': return t('session.askAllowedRun');
    case 'deny': return t('session.askDenied');
    case 'answered': return t('session.askAnswered');
    case 'stopped': return t('session.askStopped');
    default: return t('session.askClosed');
  }
}

/** An approval card or the agent's question, in the agent panel. */
export function AskCard({ ask, onAnswer }: { ask: Ask; onAnswer: (body: CardAnswer) => Promise<void> }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [text, setText] = useState('');

  if (ask.outcome !== null) {
    const bad = ask.outcome === 'deny' || ask.outcome === 'stopped' || (ask.kind === 'approval' && ask.outcome === 'timeout');
    return (
      <div className={'ask-done' + (bad ? ' bad' : '')}>
        <Icon name={ask.kind === 'question' ? 'note' : bad ? 'bad' : 'ok'} size={12} />
        <span><b>{endedText(ask)}</b> · {ask.kind === 'question' ? ask.summary : `${ask.tool}: ${ask.summary}`}
          {ask.answer ? <> · “{ask.answer}”</> : null}</span>
      </div>
    );
  }

  const send = async (body: CardAnswer) => {
    setBusy(true);
    setError('');
    try {
      await onAnswer(body);
    } catch (e) {
      setError((e as Error).message);
      setBusy(false);
    }
  };
  const submitText = (e: FormEvent) => { e.preventDefault(); if (text.trim() && !busy) send({ answer: text.trim() }); };

  // The agent handed the browser to the person to sign in: the page is in the
  // Browser panel; these answer whether they did.
  if (ask.kind === 'question' && ask.tool === 'Browser' && ask.options.length === 2) {
    return (
      <section className="ask-card question signin" aria-label={t('session.signinTitle')}>
        <div className="ask-head"><Icon name="user" size={14} /><b>{t('session.signinTitle')}</b></div>
        <p className="ask-q">{ask.summary}</p>
        <div className="ask-options">
          <button type="button" className="btn small" disabled={busy} onClick={() => send({ answer: ask.options[0] })}><Icon name="ok" size={13} />{t('session.signinDone')}</button>
          <button type="button" className="btn small outline" disabled={busy} onClick={() => send({ answer: ask.options[1] })}>{t('session.signinCant')}</button>
        </div>
        {error ? <p className="hint bad-t">{error}</p> : <p className="hint">{t('session.signinHint')}</p>}
      </section>
    );
  }

  if (ask.kind === 'question') {
    return (
      <section className="ask-card question" aria-label={t('session.agentAsks')}>
        <div className="ask-head"><Icon name="note" size={14} /><b>{t('session.agentAsks')}</b></div>
        <p className="ask-q">{ask.summary}</p>
        {ask.options.length > 0 && (
          <div className="ask-options">
            {ask.options.map((o) => (
              <button key={o} type="button" className="btn small outline" disabled={busy} onClick={() => send({ answer: o })}>{o}</button>
            ))}
          </div>
        )}
        <form className="ask-reply" onSubmit={submitText}>
          <input value={text} onChange={(e) => setText(e.target.value)} placeholder={t('session.typeAnswer')} aria-label={t('session.yourAnswer')} disabled={busy} />
          <button className="btn small" type="submit" disabled={busy || !text.trim()}>{t('session.send')}</button>
        </form>
        {error ? <p className="hint bad-t">{error}</p> : <p className="hint">{t('session.askQuestionHint')}</p>}
      </section>
    );
  }

  // The engine never applies "allow for this run" to a critical step.
  const critical = ask.summary.startsWith('CRITICAL');
  return (
    <section className={'ask-card approval' + (critical ? ' critical' : '')} aria-label={t('session.approvalNeeded')}>
      <div className="ask-head">
        <Icon name="shield" size={14} /><b>{critical ? t('session.approveCritical') : t('session.approveStep')}</b>
        <span className="chip mono">{ask.tool}</span>
      </div>
      <pre className="ask-summary">{ask.summary}</pre>
      <div className="ask-actions">
        <button type="button" className="btn small" disabled={busy} onClick={() => send({ decision: 'allow' })}>
          <Icon name="ok" size={13} />{t('session.approveOnce')}
        </button>
        {!critical && (
          <button type="button" className="btn small outline" disabled={busy} onClick={() => send({ decision: 'allow_always' })}
                  title={t('session.allowForRunTitle')}>
            {t('session.allowForRun')}
          </button>
        )}
        <span className="spacer" />
        <button type="button" className="btn small danger" disabled={busy} onClick={() => send({ decision: 'deny' })}>
          <Icon name="bad" size={13} />{t('session.deny')}
        </button>
      </div>
      {error ? <p className="hint bad-t">{error}</p> : <p className="hint">{t('session.askApprovalHint')}</p>}
    </section>
  );
}
