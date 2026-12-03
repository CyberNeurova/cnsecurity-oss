import { useState } from 'react';
import { api } from '../api/client';
import type { Finding, SessionSummary } from '../api/types';
import { isInfo, isProven, severityOf } from '../lib/format';
import { t } from '../lib/i18n';
import { Icon } from './Icon';
import { Markdown } from './Markdown';

/** At most this much of the project goes with a question. */
const MAX_DATA = 14_000;

/** The project in a few lines: its findings, chains and sessions. */
function summary(project: string, findings: Finding[], sessions: SessionSummary[], chains: { title: string; severity: string; steps: unknown[] }[]): string {
  const lines = [`Project: ${project}`, '', 'Findings (severity · status · proven · title · where):'];
  for (const f of findings.filter((x) => !isInfo(x))) {
    lines.push(`- ${severityOf(f.severity)} · ${f.status ?? 'new'} · ${isProven(f) ? 'proven' : 'not proven'} · ${f.title ?? ''} · ${f.target ?? ''}`);
  }
  if (chains.length) {
    lines.push('', 'Vulnerability chains:');
    for (const c of chains) lines.push(`- ${c.severity} · ${c.title} (${c.steps.length} steps)`);
  }
  lines.push('', 'Sessions (status · title · target):');
  for (const s of sessions) lines.push(`- ${s.status} · ${s.title} · ${s.target}`);
  const text = lines.join('\n');
  return text.length > MAX_DATA ? text.slice(0, MAX_DATA) + '\n…' : text;
}

/** Questions about the project, answered from what it holds (not a new run). */
export function ProjectAsk({ project, findings, sessions, onClose }: {
  project: string; findings: Finding[]; sessions: SessionSummary[]; onClose: () => void;
}) {
  const [question, setQuestion] = useState('');
  const [turns, setTurns] = useState<{ question: string; answer: string }[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const ask = async () => {
    const q = question.trim();
    if (!q || busy) return;
    setBusy(true);
    setError('');
    try {
      const chains = await api.chains(project).catch(() => []);
      const r = await api.viewAsk(project, { label: t('ask.label', { project }), data: summary(project, findings, sessions, chains), question: q, history: turns });
      setTurns((x) => [...x, { question: q, answer: r.answer }]);
      setQuestion('');
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="panel project-ask" aria-label={t('ask.title')}>
      <h2 className="panel-title"><Icon name="chat" size={14} />{t('ask.title')}
        <button type="button" className="icon-btn xs panel-link" aria-label={t('set.close')} onClick={onClose}><Icon name="bad" size={13} /></button>
      </h2>
      <div className="panel-pad ask-body">
        {turns.length === 0 && <p className="hint">{t('ask.hint')}</p>}
        {turns.map((x, i) => (
          <div key={i} className="ask-turn">
            <p className="ask-q">{x.question}</p>
            <div className="ask-a"><Markdown source={x.answer} /></div>
          </div>
        ))}
        {error && <div className="notice" role="alert">{error}</div>}
        <form className="ask-form" onSubmit={(e) => { e.preventDefault(); void ask(); }}>
          <input value={question} onChange={(e) => setQuestion(e.target.value)} placeholder={t('ask.placeholder')} aria-label={t('ask.title')} disabled={busy} />
          <button type="submit" className="btn small" disabled={busy || !question.trim()}>{busy ? t('ask.thinking') : t('ask.send')}</button>
        </form>
      </div>
    </section>
  );
}
