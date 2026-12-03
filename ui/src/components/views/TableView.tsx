import { useMemo, useState } from 'react';
import type { ColumnType, TableSpec, ViewRef } from '../../api/types';
import { locale, t } from '../../lib/i18n';
import { isHttp, severityOf } from '../../lib/format';
import { Icon } from '../Icon';
import { canOpen, refLabel, statusTone, useOpenRef } from './context';

const PAGE = 200;

function Cell({ value, type }: { value: unknown; type: ColumnType }) {
  if (value == null || value === '') return <span className="hint">–</span>;
  const text = typeof value === 'string' ? value : String(value);
  switch (type) {
    case 'number': return <span className="num">{typeof value === 'number' ? value.toLocaleString(locale()) : text}</span>;
    case 'status': return <span className={'pill sm ' + statusTone(text)}><span className="dot" />{text}</span>;
    case 'severity': {
      const sev = severityOf(text);
      return <span className={'sev sev-' + sev}>{sev}</span>;
    }
    case 'link': return isHttp(text) ? <a href={text} target="_blank" rel="noopener noreferrer">{text}</a> : <span>{text}</span>;
    case 'code': return <code>{text}</code>;
    default: return <span>{text}</span>;
  }
}

const compare = (a: unknown, b: unknown) => {
  if (typeof a === 'number' && typeof b === 'number') return a - b;
  if (a == null) return 1;
  if (b == null) return -1;
  return String(a).localeCompare(String(b), undefined, { numeric: true });
};

export function TableView({ spec, compact = false }: { spec: TableSpec; compact?: boolean }) {
  const openRef = useOpenRef();
  const [sort, setSort] = useState<{ key: string; dir: 1 | -1 } | null>(null);
  const [query, setQuery] = useState('');
  const [shown, setShown] = useState(compact ? 25 : PAGE);
  const hasRefs = spec.rows.some((r) => canOpen(r.ref));

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = q ? spec.rows.filter((r) => spec.columns.some((c) => String(r[c.key] ?? '').toLowerCase().includes(q))) : [...spec.rows];
    if (sort) list.sort((a, b) => compare(a[sort.key], b[sort.key]) * sort.dir);
    return list;
  }, [spec, query, sort]);

  const sortBy = (key: string) => setSort((s) => (s?.key === key ? (s.dir === 1 ? { key, dir: -1 } : null) : { key, dir: 1 }));

  return (
    <div className={'vtable' + (compact ? ' compact' : '')}>
      {!compact && (
        <div className="diagram-tools">
          <input type="search" placeholder={t('session2.filterRows')} value={query} aria-label={t('session2.filterRows')} onChange={(e) => setQuery(e.target.value)} />
          <span className="hint">{rows.length === spec.rows.length ? t('session2.rowsCount', { n: spec.rows.length }) : t('session2.rowsOf', { shown: rows.length, total: spec.rows.length })}</span>
        </div>
      )}
      <div className="vtable-scroll">
        <table>
          <thead>
            <tr>
              {spec.columns.map((c) => (
                <th key={c.key} className={c.type === 'number' ? 'num' : undefined}
                    aria-sort={sort?.key === c.key ? (sort.dir === 1 ? 'ascending' : 'descending') : undefined}>
                  <button type="button" onClick={() => sortBy(c.key)}>
                    {c.label}{sort?.key === c.key ? (sort.dir === 1 ? ' ↑' : ' ↓') : ''}
                  </button>
                </th>
              ))}
              {hasRefs && <th aria-label={t('session2.open')} />}
            </tr>
          </thead>
          <tbody>
            {rows.slice(0, shown).map((r, i) => (
              <tr key={i}>
                {spec.columns.map((c) => <td key={c.key} className={c.type === 'number' ? 'num' : undefined}><Cell value={r[c.key]} type={c.type} /></td>)}
                {hasRefs && (
                  <td className="open">
                    {canOpen(r.ref) && openRef && (
                      <button type="button" className="icon-btn sm" title={refLabel(r.ref as ViewRef)} aria-label={t('session2.openWhat', { what: refLabel(r.ref as ViewRef) })}
                              onClick={() => openRef(r.ref as ViewRef)}><Icon name="arrow" size={13} /></button>
                    )}
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {rows.length > shown && (
        <button type="button" className="link-btn vtable-more" onClick={() => setShown((n) => n + PAGE)}>
          {t('session2.showMore', { n: Math.min(PAGE, rows.length - shown), total: rows.length - shown })}
        </button>
      )}
    </div>
  );
}
