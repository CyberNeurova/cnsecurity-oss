import { useEffect, useMemo, useState } from 'react';
import { api } from '../api/client';
import type { ProjectAsset, ProjectAssets } from '../api/types';
import { t } from '../lib/i18n';
import { Icon } from './Icon';

const RESULT_TONE: Record<string, string> = { clean: 'ok', finding: 'bad', blocked: 'warn', skipped: 'muted' };

function name(a: ProjectAsset): string {
  if (a.kind === 'url') return a.url ?? a.key;
  if (a.kind === 'service') return `${a.host}:${a.port}${a.service ? ` · ${a.service}` : ''}`;
  return a.host;
}

/** The project's assets and what was tested on each, from its runs' scans. */
export function AssetsCard({ project }: { project: string }) {
  const [data, setData] = useState<ProjectAssets | null>(null);
  const [show, setShow] = useState<'gaps' | 'all'>('gaps');
  useEffect(() => { api.assets(project).then(setData, () => setData(null)); }, [project]);
  const rows = useMemo(() => (data?.assets ?? []).filter((a) => show === 'all' || a.missing.length > 0).slice(0, 80), [data, show]);
  if (!data || data.total === 0) return null;
  const s = data.summary;
  const pct = s.checks_expected ? Math.round((100 * s.checks_done) / s.checks_expected) : 0;

  return (
    <section className="card span-full">
      <div className="card-head">
        <h2><Icon name="target" size={15} />{t('projects.assetsTitle')}</h2>
        <div className="seg" role="group" aria-label={t('projects.whichAssets')}>
          <button type="button" aria-pressed={show === 'gaps'} onClick={() => setShow('gaps')}>{t('projects.stillToTest')}</button>
          <button type="button" aria-pressed={show === 'all'} onClick={() => setShow('all')}>{t('projects.all')}</button>
        </div>
      </div>
      <div className="card-body">
        <p className="hint">
          {[
            t(s.hosts === 1 ? 'projects.hostsOne' : 'projects.hostsOther', { n: s.hosts }),
            t(s.services === 1 ? 'projects.servicesOne' : 'projects.servicesOther', { n: s.services }),
            t(s.urls === 1 ? 'projects.addressesOne' : 'projects.addressesOther', { n: s.urls }),
            ...(s.checks_expected > 0 ? [t('projects.checksDone', { pct })] : []),
            ...(s.leads ? [t(s.leads === 1 ? 'projects.scannerLeadsOne' : 'projects.scannerLeadsOther', { n: s.leads })] : []),
          ].join(' · ')}
        </p>
        {s.checks_expected > 0 && <div className="cov-bar" aria-hidden="true"><i style={{ width: `${pct}%` }} /></div>}
        <ul className="as-list">
          {rows.map((a) => (
            <li key={a.key}>
              <span className="mono as-name" title={a.key}>{name(a)}</span>
              {a.status != null && <span className="hint">{a.status}</span>}
              {(a.product || a.title) && <span className="hint as-what">{a.product ?? a.title}</span>}
              <span className="as-checks">
                {Object.entries(a.tested).map(([c, t]) => <span key={c} className={'chip ' + (RESULT_TONE[t.result] ?? '')} title={t.note ?? t.result}>{c}</span>)}
                {a.missing.map((c) => <span key={c} className="chip todo" title={t('projects.notChecked')}>{c}</span>)}
              </span>
              {a.leads.length > 0 && <span className="hint" title={a.leads.join('\n')}>{t(a.leads.length === 1 ? 'projects.leadOne' : 'projects.leadOther', { n: a.leads.length })}</span>}
            </li>
          ))}
          {rows.length === 0 && <li className="hint">{t('projects.allChecked')}</li>}
        </ul>
        {data.total > rows.length && <p className="hint">{show === 'all' ? t('projects.showingAll', { n: rows.length, total: data.total }) : t('projects.showingUntested', { n: rows.length })}</p>}
      </div>
    </section>
  );
}
