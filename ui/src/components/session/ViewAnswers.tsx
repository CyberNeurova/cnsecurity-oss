import { useEffect, useLayoutEffect, useRef } from 'react';
import { api, type Proposal } from '../../api/client';
import { t } from '../../lib/i18n';
import { Icon } from '../Icon';
import { Markdown } from '../Markdown';

/** One question in a section's conversation, and its answer once it comes. */
export interface ViewAnswer {
  id: number;
  label: string;
  question: string;
  answer?: string;
  error?: string;
  proposal?: Proposal | null;
}

/** A section's conversation key: its label without the item count ("Activity · Failed"). */
export const sectionKey = (label: string) => label.replace(/\s*\(\d+\)\s*$/, '').trim();

const clock = (secs: number) => new Date(secs * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

/** The helper's message for the main agent: the person sends it or not; after
 * the wait the helper decides, and the card says what it did. */
function ProposalCard({ project, p, onChange }: { project: string; p: Proposal; onChange: (p: Proposal) => void }) {
  // While it waits, look again now and then: the helper may decide on its own.
  const changed = useRef(onChange);
  changed.current = onChange;
  useEffect(() => {
    if (p.state !== 'waiting') return;
    const timer = window.setInterval(() => {
      api.proposal(project, p.id).then((q) => changed.current(q), () => {});
    }, 15_000);
    return () => window.clearInterval(timer);
  }, [project, p.id, p.state]);

  const decide = (send: boolean) => api.decideProposal(project, p.id, send).then(onChange, () => {});
  const done: Record<Exclude<Proposal['state'], 'waiting'>, string> = {
    sent: t('helper.sent'),
    declined: t('helper.declined'),
    sent_by_helper: t('helper.sentByHelper'),
    dropped: t('helper.dropped'),
  };
  return (
    <div className={'helper-card ' + p.urgency + (p.state !== 'waiting' ? ' decided' : '')}>
      <div className="helper-head">
        <Icon name="send" size={12} />
        <strong>{t('helper.forAgent')}</strong>
        <span className={'helper-urgency ' + p.urgency}>{p.urgency === 'critical' ? t('helper.critical') : t('helper.useful')}</span>
      </div>
      <p className="helper-msg">{p.message}</p>
      {p.why && <p className="hint">{p.why}</p>}
      {p.state === 'waiting' ? (
        <div className="helper-actions">
          <button type="button" className="btn small" onClick={() => void decide(true)}>{t('helper.send')}</button>
          <button type="button" className="btn outline small" onClick={() => void decide(false)}>{t('helper.dontSend')}</button>
          <span className="hint">{t('helper.decidesAt', { time: clock(p.decide_at) })}</span>
        </div>
      ) : (
        <p className="helper-outcome">
          <Icon name={p.state === 'sent' || p.state === 'sent_by_helper' ? 'ok' : 'close'} size={12} />
          {done[p.state]}{p.outcome ? ` ${p.outcome}` : ''}
        </p>
      )}
    </div>
  );
}

/** The conversations about this session's sections: one thread per section.
 * `docked`: in the side panel, always open and as tall as the panel, so the
 * section asked about keeps the page's height. */
export function SectionChat({ project, threads, shown, current, open, onOpen, onShow, onClear, onProposal, docked = false }: {
  project: string;
  /** Every section's conversation, by section key. */
  threads: Record<string, ViewAnswer[]>;
  /** The thread on show. */
  shown: string | null;
  /** The section the page shows now: questions go to its thread. */
  current: string | null;
  open: boolean;
  onOpen: (open: boolean) => void;
  onShow: (key: string) => void;
  onClear: (key: string) => void;
  onProposal: (key: string, id: number, p: Proposal) => void;
  docked?: boolean;
}) {
  const keys = Object.keys(threads).filter((k) => threads[k].length > 0);
  const key = shown && threads[shown]?.length ? shown : current && threads[current]?.length ? current : keys[keys.length - 1] ?? null;
  const thread = key ? threads[key] : [];
  const body = useRef<HTMLDivElement>(null);
  const last = thread[thread.length - 1];
  useLayoutEffect(() => {
    const el = body.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [open, key, thread.length, last?.answer, last?.error]);
  if (!keys.length || !key) return null;
  // Another section's thread stays folded unless the person picked it.
  open = docked || (open && (key === current || shown === key));
  const waiting = thread.some((a) => a.proposal?.state === 'waiting');

  return (
    <section className={'sec-chat' + (open ? ' open' : '') + (docked ? ' docked' : '')} aria-label={t('chat.title')}>
      <div className="sec-chat-head">
        <button type="button" className="sec-chat-toggle" aria-expanded={open} disabled={docked} onClick={() => onOpen(!open)}>
          {!docked && <Icon name={open ? 'down' : 'chevron'} size={13} />}
          {!docked && <span className="sec-chat-title">{t('chat.title')}</span>}
          <span className="sec-chat-key">{key}</span>
          <span className="count">{thread.length}</span>
          {waiting && <span className="helper-urgency sec-chat-wait" title={t('chat.waitingHint')}>{t('chat.waitingForYou')}</span>}
        </button>
        <span className="spacer" />
        {keys.length > 1 && (
          <div className="sec-chat-others" role="group" aria-label={t('chat.others')}>
            {keys.filter((k) => k !== key).map((k) => (
              <button key={k} type="button" className="filter" onClick={() => { onShow(k); onOpen(true); }}>
                {k} <span className="n">{threads[k].length}</span>
              </button>
            ))}
          </div>
        )}
        {open && (
          <button type="button" className="link-btn" onClick={() => onClear(key)}>{t('chat.clear')}</button>
        )}
      </div>
      {open && (
        <div className="sec-chat-body" ref={body} aria-live="polite">
          {key !== current && <p className="hint sec-chat-note">{t('chat.otherSection')}</p>}
          {thread.map((a) => (
            <div key={a.id} className="sec-turn">
              <p className="sec-q">{a.question}</p>
              <div className="sec-a">
                {a.error ? <p className="bad-t">{a.error}</p>
                  : a.answer == null ? <p className="hint"><Icon name="wait" size={12} spin /> {t('helper.reading')}</p>
                  : <Markdown source={a.answer} />}
                {a.proposal && <ProposalCard project={project} p={a.proposal} onChange={(p) => onProposal(key, a.id, p)} />}
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
