import { useEffect, useState } from 'react';
import { api } from '../api/client';
import type { RelatedHost } from '../api/types';
import { t } from '../lib/i18n';
import { Icon } from './Icon';

/** Hosts the target uses that are outside the scope; a person may add one. */
export function RelatedCard({ project, onAdded }: { project: string; onAdded: () => void }) {
  const [hosts, setHosts] = useState<RelatedHost[]>([]);
  const [program, setProgram] = useState(false);
  const [asking, setAsking] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const load = () => api.related(project).then((r) => { setHosts(r.hosts); setProgram(r.program); }, () => setHosts([]));
  useEffect(() => { setAsking(null); setError(''); load(); }, [project]); // eslint-disable-line react-hooks/exhaustive-deps

  const add = async (host: string) => {
    setBusy(true);
    setError('');
    try {
      await api.addRelated(project, host);
      setAsking(null);
      await load();
      onAdded();
    } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  };

  if (hosts.length === 0) return null;
  return (
    <section className="card span-full">
      <div className="card-head"><h2><Icon name="globe" size={15} />{t('projects.related.title')}</h2></div>
      <div className="card-body">
        <p className="hint">{t(program ? 'projects.related.program' : 'projects.related.hint')}</p>
        <ul className="as-list">
          {hosts.map((h) => (
            <li key={h.host}>
              <span className="mono as-name" title={h.examples.join('\n')}>{h.host}</span>
              <span className="chip">{t(`projects.related.${h.relation}`)}</span>
              <span className="hint as-what">{t('projects.related.requests', { n: h.requests })}</span>
              {!program && h.relation !== 'excluded' && asking !== h.host && (
                <button type="button" className="link-btn" onClick={() => setAsking(h.host)}>{t('projects.related.add')}</button>
              )}
              {asking === h.host && (
                <span className="as-checks">
                  <span className="hint">{t('projects.related.confirm')}</span>
                  <button type="button" className="btn small" disabled={busy} onClick={() => add(h.host)}>{t('projects.related.yes')}</button>
                  <button type="button" className="btn outline small" disabled={busy} onClick={() => setAsking(null)}>{t('findings.cancel')}</button>
                </span>
              )}
            </li>
          ))}
        </ul>
        {error && <div className="notice" role="alert">{error}</div>}
      </div>
    </section>
  );
}
