import { useEffect, useMemo, useState } from 'react';
import { api } from '../../api/client';
import type { DiagramEdge, DiagramNode, DiagramSpec, FileEntry, Finding } from '../../api/types';
import { severityOf, SEVERITIES } from '../../lib/format';
import { t } from '../../lib/i18n';
import { SkeletonLines } from '../Skeleton';
import { DiagramView } from '../views/DiagramView';
import { codeSpot } from './ReviewTab';

/** Folders that are someone else's code or build output: not drawn. */
const SKIP = /(^|\/)(node_modules|\.git|\.cnsecurity|\.neurova|dist|build|target|out|vendor|__pycache__|\.venv|venv|\.next|\.cache|coverage)(\/|$)/;
const MAX_NODES = 600;

/** The project's files as an interactive tree: folders, files, and the issues in each. */
export function fileTree(root: string, entries: FileEntry[], findings: Finding[]): DiagramSpec {
  const worst = new Map<string, string>();
  const count = new Map<string, number>();
  for (const f of findings) {
    const at = codeSpot(f.target);
    if (!at) continue;
    const s = severityOf(f.severity);
    // The file and every folder above it carry its worst issue.
    const parts = at.path.split('/');
    for (let i = parts.length; i > 0; i--) {
      const p = parts.slice(0, i).join('/');
      const was = worst.get(p);
      if (!was || SEVERITIES.indexOf(s as never) < SEVERITIES.indexOf(was as never)) worst.set(p, s);
      count.set(p, (count.get(p) ?? 0) + 1);
    }
  }
  const nodes: DiagramNode[] = [{ id: '/', label: root, kind: t('tree.project') }];
  const edges: DiagramEdge[] = [];
  const shown = entries.filter((e) => !SKIP.test(e.path)).slice(0, MAX_NODES);
  const ids = new Set(['/']);
  for (const e of shown) {
    const parts = e.path.split('/');
    // Folders above it, even when the listing names only the file.
    for (let i = 1; i <= parts.length; i++) {
      const p = parts.slice(0, i).join('/');
      if (ids.has(p)) continue;
      ids.add(p);
      const isDir = i < parts.length || e.dir;
      const n = count.get(p) ?? 0;
      nodes.push({
        id: p,
        label: parts[i - 1] + (isDir ? '/' : ''),
        kind: n === 1 ? t('tree.issueOne') : n ? t('tree.issues', { n }) : isDir ? t('tree.folder') : undefined,
        status: worst.get(p),
        group: parts.length > 1 ? parts[0] : undefined,
        ref: isDir ? undefined : { file: p },
      });
      edges.push({ from: i === 1 ? '/' : parts.slice(0, i - 1).join('/'), to: p });
    }
  }
  return { id: 'file-tree', kind: 'diagram', title: root, layout: 'tree', mode: 'replace', nodes, edges, groups: [] };
}

export function FileTreeGraph({ project, findings }: { project: string; findings: Finding[] }) {
  const [entries, setEntries] = useState<FileEntry[] | null>(null);
  const [error, setError] = useState('');
  useEffect(() => {
    api.files(project).then((l) => setEntries(l.entries), (e) => { setEntries([]); setError((e as Error).message); });
  }, [project]);
  const spec = useMemo(() => (entries ? fileTree(project, entries, findings) : null), [entries, findings, project]);
  if (error) return <div className="notice">{error}</div>;
  if (!spec) return <SkeletonLines rows={6} label={t('tree.loading')} />;
  if (spec.nodes.length <= 1) return <div className="card empty"><strong>{t('tree.empty')}</strong></div>;
  return <DiagramView spec={spec} findings={findings} />;
}
