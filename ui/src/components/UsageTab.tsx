import { useEffect, useState } from 'react';
import { api } from '../api/client';
import type { Usage } from '../api/types';
import { t } from '../lib/i18n';
import { SkeletonLines } from './Skeleton';

type All = Awaited<ReturnType<typeof api.usage>>;

export function tokensText(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(n >= 10_000 ? 0 : 1)}K`;
  return String(n);
}

function Totals({ u }: { u: Usage }) {
  return (
    <div className="us-totals">
      <div><b>{tokensText(u.input_tokens + u.output_tokens)}</b><span className="hint">{t('findings.usage.tokens')}</span></div>
      <div><b>{tokensText(u.input_tokens)}</b><span className="hint">{t('findings.usage.sent')}</span></div>
      <div><b>{tokensText(u.output_tokens)}</b><span className="hint">{t('findings.usage.written')}</span></div>
      <div><b>{u.calls}</b><span className="hint">{t('findings.usage.calls')}{u.failed ? ` · ${t('findings.usage.failedN', { n: u.failed })}` : ''}</span></div>
      {u.failovers > 0 && <div><b>{u.failovers}</b><span className="hint">{t('findings.usage.failover')}</span></div>}
    </div>
  );
}

/** Settings → Usage: this person's model use, in all, per project and per model. */
export function UsageTab() {
  const [all, setAll] = useState<All | null>(null);
  const [error, setError] = useState('');
  useEffect(() => { api.usage().then(setAll, (e) => setError((e as Error).message)); }, []);
  const models = all ? Object.entries(all.total.models).sort((a, b) => (b[1].input_tokens + b[1].output_tokens) - (a[1].input_tokens + a[1].output_tokens)) : [];

  return (
    <div className="set-section">
      <h3>{t('findings.usage.title')}</h3>
      <p className="hint">{t('findings.usage.lede')}</p>
      {error && <div className="notice" role="alert">{error}</div>}
      {!all && !error && <SkeletonLines rows={3} label={t('findings.usage.loading')} />}
      {all && all.total.calls === 0 && <p className="hint">{t('findings.usage.none')}</p>}
      {all && all.total.calls > 0 && (
        <>
          <Totals u={all.total} />
          <h4>{t('findings.usage.byProject')}</h4>
          <table className="us-table">
            <thead><tr><th>{t('findings.usage.project')}</th><th>{t('findings.usage.runs')}</th><th>{t('findings.usage.tokensCol')}</th><th>{t('findings.usage.callsCol')}</th></tr></thead>
            <tbody>
              {all.projects.map((p) => (
                <tr key={p.project}><td>{p.project}</td><td>{p.runs}</td><td>{tokensText(p.usage.input_tokens + p.usage.output_tokens)}</td><td>{p.usage.calls}</td></tr>
              ))}
            </tbody>
          </table>
          <h4>{t('findings.usage.byModel')}</h4>
          <table className="us-table">
            <thead><tr><th>{t('findings.usage.model')}</th><th>{t('findings.usage.sentCol')}</th><th>{t('findings.usage.writtenCol')}</th><th>{t('findings.usage.callsCol')}</th></tr></thead>
            <tbody>
              {models.map(([m, u]) => (
                <tr key={m}><td>{m}</td><td>{tokensText(u.input_tokens)}</td><td>{tokensText(u.output_tokens)}</td><td>{u.calls}{u.failed ? ` (${t('findings.usage.failedN', { n: u.failed })})` : ''}</td></tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </div>
  );
}
