import { useEffect, useState } from 'react';
import { api } from '../api/client';
import type { Finding } from '../api/types';
import { t } from '../lib/i18n';
import { Icon } from './Icon';
import { Findings, InfoReview } from './mission/Findings';
import { isInfo, isProven } from '../lib/format';
import { SkeletonLines } from './Skeleton';

/** One findings ledger across every project. */
export function FindingsPage() {
  const [findings, setFindings] = useState<Finding[] | null>(null);
  const [error, setError] = useState('');
  // A folder: everything, a project, or one scan of a project.
  const [folder, setFolder] = useState<string>('all');
  const [info, setInfo] = useState(false);

  useEffect(() => {
    api.allFindings().then(setFindings, (e) => { setFindings([]); setError((e as Error).message); });
  }, []);

  const all = findings ?? [];
  const scanKey = (f: Finding) => `${f.project ?? ''}\u0000${f.session ?? ''}`;
  const inFolder = (f: Finding) => folder === 'all' || folder === `p:${f.project ?? ''}` || folder === `s:${scanKey(f)}`;
  const counted = (list: Finding[]) => list.filter((f) => !isInfo(f) && isProven(f)).length;
  // Projects, each with its scans: the folders on the left.
  const tree = [...new Set(all.map((f) => f.project ?? ''))].sort().map((p) => {
    const mine = all.filter((f) => (f.project ?? '') === p);
    const scans = [...new Set(mine.map((f) => f.session ?? ''))].map((sid) => {
      const list = mine.filter((f) => (f.session ?? '') === sid);
      return { key: `s:${p}\u0000${sid}`, name: list[0]?.scan || t('findings.otherScans'), list };
    }).sort((a, b) => counted(b.list) - counted(a.list));
    return { key: `p:${p}`, name: p, list: mine, scans };
  });
  const inProject = all.filter(inFolder);
  const shown = inProject.filter((f) => !isInfo(f));
  const infoItems = inProject.filter(isInfo);

  return (
    <div className="page fit">
      <header className="page-head">
        <div>
          <h1>{t('findings.title')}</h1>
          <p className="page-lede">{t('findings.pageLede')}</p>
        </div>
      </header>
      {error && <div className="notice" style={{ marginBottom: '0.75rem' }}>{error}</div>}
      {findings !== null && infoItems.length > 0 && (
        <div className="filters" style={{ marginBottom: '0.75rem' }}>
          <button type="button" className="filter" aria-pressed={!info} onClick={() => setInfo(false)}>{t('session.tabFindings')} {shown.filter(isProven).length}</button>
          <button type="button" className="filter" aria-pressed={info} onClick={() => setInfo(true)}><Icon name="info" size={12} />{t('findings.infoTab')} {infoItems.length}</button>
        </div>
      )}
      {findings === null ? <SkeletonLines rows={6} label={t('findings.loading')} /> : (
        <div className="findings-folders fit-body">
          <nav className="folder-rail" aria-label={t('findings.folders')}>
            <button type="button" className="folder" aria-current={folder === 'all' ? 'true' : undefined} onClick={() => setFolder('all')}>
              <Icon name="flag" size={13} /><span>{t('findings.allProjects')}</span><span className="n">{counted(all)}</span>
            </button>
            {tree.map((p) => (
              <div key={p.key} className="folder-group">
                <button type="button" className="folder project" aria-current={folder === p.key ? 'true' : undefined} onClick={() => setFolder(p.key)}>
                  <Icon name="folder" size={13} /><span>{p.name}</span><span className="n">{counted(p.list)}</span>
                </button>
                {p.scans.map((sc) => (
                  <button key={sc.key} type="button" className="folder scan" aria-current={folder === sc.key ? 'true' : undefined} onClick={() => setFolder(sc.key)} title={sc.name}>
                    <Icon name="folder" size={12} /><span>{sc.name}</span><span className="n">{counted(sc.list)}</span>
                  </button>
                ))}
              </div>
            ))}
          </nav>
          <div className="folder-main">
            {info && infoItems.length > 0 ? <InfoReview items={infoItems} />
              : <Findings findings={shown} over everywhere infoCount={infoItems.length} onShowInfo={() => setInfo(true)} />}
          </div>
        </div>
      )}
    </div>
  );
}
