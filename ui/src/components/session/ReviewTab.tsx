import { useState } from 'react';
import type { Finding } from '../../api/types';
import { isProven, severityOf, SEVERITIES } from '../../lib/format';
import { t } from '../../lib/i18n';
import { Icon } from '../Icon';
import { Markdown } from '../Markdown';

/** Where in the code an issue is: "src/app.py:42" → path and line. */
export function codeSpot(target: string | undefined): { path: string; line: number | null } | null {
  const m = /^(?!https?:)([^\s:]+\.[A-Za-z0-9]+)(?::(\d+))?/.exec((target ?? '').trim());
  return m ? { path: m[1], line: m[2] ? Number(m[2]) : null } : null;
}

export type IssueKind = 'security' | 'bug' | 'bottleneck' | 'other';

export function kindOf(f: Finding): IssueKind {
  const c = (f.category ?? '').toLowerCase();
  if (/perf|bottleneck|slow|latency|memory|n\+1|complexity/.test(c)) return 'bottleneck';
  if (/bug|logic|crash|correct|race|reliab|error-handling|leak/.test(c)) return 'bug';
  if (/inject|sqli|xss|xxe|ssrf|deserial|secret|auth|misconfig|cve|crypto|traversal|rce|csrf|idor/.test(c)) return 'security';
  return 'other';
}

const KINDS: IssueKind[] = ['security', 'bug', 'bottleneck', 'other'];

/** A codebase review: the issues the agents found in the code, by kind, each
 * opening its file, discussed here, or fixed with a patch the person approves. */
export function ReviewTab({ issues, onOpen, onDiscuss, onPatch }: {
  issues: Finding[];
  onOpen: (path: string, line: number | null) => void;
  onDiscuss: (f: Finding) => void;
  onPatch: (f: Finding) => void;
}) {
  const [kind, setKind] = useState<IssueKind | 'all'>('all');
  const [open, setOpen] = useState<string | null>(null);
  const counts = KINDS.map((k) => [k, issues.filter((f) => kindOf(f) === k).length] as const).filter(([, n]) => n > 0);
  const shown = issues
    .filter((f) => kind === 'all' || kindOf(f) === kind)
    .sort((a, b) => SEVERITIES.indexOf(severityOf(a.severity)) - SEVERITIES.indexOf(severityOf(b.severity)));

  if (!issues.length) {
    return <div className="card empty"><strong>{t('review.none')}</strong>{t('review.noneHint')}</div>;
  }
  return (
    <div className="review-tab">
      <div className="filters" role="group" aria-label={t('review.title')}>
        <button type="button" className="filter" aria-pressed={kind === 'all'} onClick={() => setKind('all')}>{t('review.all')} <span className="n">{issues.length}</span></button>
        {counts.map(([k, n]) => (
          <button key={k} type="button" className="filter" aria-pressed={kind === k} onClick={() => setKind(k)}>{t(`review.kind.${k}`)} <span className="n">{n}</span></button>
        ))}
      </div>
      <div className="review-list">
        {shown.map((f, i) => {
          const spot = codeSpot(f.target);
          const key = f.id ?? String(i);
          const s = severityOf(f.severity);
          const isOpen = open === key;
          return (
            <article key={key} className={'review-issue sev-' + s}>
              <button type="button" className="review-head" aria-expanded={isOpen} onClick={() => setOpen(isOpen ? null : key)}>
                <Icon name={isOpen ? 'down' : 'chevron'} size={13} />
                <span className={'sev-dot sev-' + s} />
                <span className="review-title">{f.title ?? t('session.untitled')}</span>
                <span className="method-cat">{t(`review.kind.${kindOf(f)}`)}</span>
                {!isProven(f) && <span className="method-src">{t('review.unproven')}</span>}
              </button>
              {spot && (
                <button type="button" className="link-btn review-where" onClick={() => onOpen(spot.path, spot.line)}>
                  <Icon name="code" size={12} />{spot.path}{spot.line ? `:${spot.line}` : ''}
                </button>
              )}
              {isOpen && (
                <div className="review-body">
                  {f.description && <Markdown source={f.description} />}
                  {f.evidence && <pre className="review-code">{f.evidence}</pre>}
                  {f.business_impact && <p><b>{t('review.impact')}</b> {f.business_impact}</p>}
                  {f.remediation && <div><b>{t('review.fix')}</b><Markdown source={f.remediation} /></div>}
                </div>
              )}
              <div className="review-actions">
                <button type="button" className="btn outline small" onClick={() => onDiscuss(f)}><Icon name="note" size={12} />{t('review.discuss')}</button>
                <button type="button" className="btn small" onClick={() => onPatch(f)}><Icon name="code" size={12} />{t('review.patch')}</button>
              </div>
            </article>
          );
        })}
      </div>
    </div>
  );
}
