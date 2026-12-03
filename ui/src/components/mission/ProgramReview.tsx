import { useEffect, useState } from 'react';
import { api } from '../../api/client';
import type { ProgramReview as Review, ProgramSummary } from '../../api/types';
import { t } from '../../lib/i18n';
import { Icon } from '../Icon';

const VERDICT: Record<Review['verdict'], { cls: string; label: () => string }> = {
  ready: { cls: 'ok', label: () => t('session.verdictReady') },
  check: { cls: 'warn', label: () => t('session.verdictCheck') },
  not_ready: { cls: 'bad', label: () => t('session.verdictNotReady') },
  out_of_scope: { cls: 'bad', label: () => t('session.verdictOutOfScope') },
};

const remembered = (project: string): { platform: string; handle: string; name: string } | null => {
  try { const v = localStorage.getItem(`cn.reviewProgram.${project}`); return v ? JSON.parse(v) : null; } catch { return null; }
};

/** Check a finding against a bug bounty program's rules before sending it. */
export function ProgramReview({ project, finding }: { project: string; finding: string }) {
  const [program, setProgram] = useState(() => remembered(project));
  const [q, setQ] = useState('');
  const [hits, setHits] = useState<ProgramSummary[]>([]);
  const [review, setReview] = useState<Review | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (q.trim().length < 2) { setHits([]); return; }
    const t = setTimeout(() => { api.programs({ q, limit: 8 }).then((r) => setHits(r.programs), () => setHits([])); }, 250);
    return () => clearTimeout(t);
  }, [q]);

  const run = async (p: { platform: string; handle: string; name: string }) => {
    setProgram(p);
    try { localStorage.setItem(`cn.reviewProgram.${project}`, JSON.stringify(p)); } catch { /* */ }
    setBusy(true); setError(''); setReview(null); setHits([]); setQ('');
    try { setReview(await api.reviewFinding(project, finding, p.platform, p.handle)); } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  };

  return (
    <div className="pr-box">
      <div className="pr-pick">
        {program && <button type="button" className="btn small" disabled={busy} onClick={() => run(program)}>{busy ? t('session.checking') : t('session.checkAgainst', { name: program.name })}</button>}
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder={program ? t('session.findAnother') : t('session.findProgram')} aria-label={t('session.findAProgram')} />
      </div>
      {hits.length > 0 && (
        <ul className="pr-hits" role="listbox" aria-label={t('session.programs')}>
          {hits.map((p) => (
            <li key={`${p.platform}/${p.handle}`}>
              <button type="button" role="option" aria-selected={false} onClick={() => run({ platform: p.platform, handle: p.handle, name: p.name })}>
                <b>{p.name}</b><span className="hint">{p.platform_name}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
      {error && <div className="notice" role="alert">{error}</div>}
      {review && (
        <div className="pr-result">
          <div className={'pr-verdict ' + VERDICT[review.verdict].cls}>{VERDICT[review.verdict].label()}</div>
          <ul>
            {review.checks.map((c, i) => (
              <li key={i} className={'pr-' + c.state}>
                <Icon name={c.state === 'ok' ? 'ok' : c.state === 'fail' ? 'bad' : 'info'} size={12} />
                <span>{c.id === 'rules' ? <>{t('session.readRules')} <a href={review.program.url} target="_blank" rel="noreferrer">{review.program.name}</a></> : c.text}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
