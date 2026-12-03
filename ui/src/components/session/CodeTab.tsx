import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { api } from '../../api/client';
import type { FileBody, FileEntry, Finding } from '../../api/types';
import { kindOf, MODE_LABEL, MODES, type ViewMode } from '../../lib/fileKinds';
import { bytes, severityOf } from '../../lib/format';
import { t } from '../../lib/i18n';
import type { Action } from '../../state/mission';
import { downloadFile, FileViewer } from '../FileViewer';
import { Grip, useStoredSize } from '../Grip';
import { rem } from '../../lib/scale';
import { Icon, type IconName } from '../Icon';
import { DiffView, type LineIssue } from '../viewers';
import type { Patch } from '../../api/client';
import type { RailContext } from './RunComposer';
import { Markdown } from '../Markdown';
import { SkeletonLines, SkeletonList } from '../Skeleton';

interface Dir { name: string; path: string; dirs: Map<string, Dir>; files: FileEntry[] }

/** Where runs put what they make (`cn_security::output::OUTPUT_DIR`). */
const OUTPUT_DIR = 'agent-output';

function buildTree(entries: FileEntry[]): Dir {
  const root: Dir = { name: '', path: '', dirs: new Map(), files: [] };
  for (const e of entries) {
    const parts = e.path.split('/');
    let node = root;
    const upto = e.dir ? parts.length : parts.length - 1;
    for (let i = 0; i < upto; i++) {
      const path = parts.slice(0, i + 1).join('/');
      let next = node.dirs.get(parts[i]);
      if (!next) { next = { name: parts[i], path, dirs: new Map(), files: [] }; node.dirs.set(parts[i], next); }
      node = next;
    }
    if (!e.dir) node.files.push(e);
  }
  return root;
}

const LOC = /([\w.@-]+(?:\/[\w.@-]+)*\.[A-Za-z0-9]+)(?:(?::|#L|,?\s+line\s+)(\d+))?/i;

/** Where a finding points in the workspace, read from its target or evidence. */
function locate(f: Finding, files: FileEntry[]): { path: string; line: number | null } | null {
  let found: { path: string; line: number | null } | null = null;
  for (const text of [f.target, f.evidence?.split('\n')[0]]) {
    if (!text || /^[a-z]+:\/\//i.test(text.trim())) continue;
    const m = text.match(LOC);
    if (!m) continue;
    const want = m[1].replace(/^\.?\//, '');
    const hit = files.find((e) => !e.dir && (e.path === want || e.path.endsWith('/' + want) || want.endsWith('/' + e.path)));
    if (!hit) continue;
    if (m[2]) return { path: hit.path, line: Number(m[2]) };
    found ??= { path: hit.path, line: null };
  }
  return found;
}

/** The icon a file shows in the tree and its tab. */
function fileIcon(path: string): IconName {
  switch (kindOf(path, false)) {
    case 'image': case 'svg': return 'image';
    case 'markdown': case 'pdf': return 'doc';
    case 'har': return 'globe';
    case 'csv': case 'jsonl': return 'table';
    case 'json': case 'html': return 'code';
    default: return 'file';
  }
}

const TREE_W = 260;
/** Below this width the list and the file take turns at full size. */
const NARROW = 720;

/** Whether `el` is narrower than `width`, kept current as it resizes. */
function useNarrow(el: React.RefObject<HTMLElement | null>, width: number): boolean {
  const [narrow, setNarrow] = useState(false);
  useEffect(() => {
    const node = el.current;
    if (!node) return;
    const ro = new ResizeObserver(([entry]) => setNarrow(entry.contentRect.width < width));
    ro.observe(node);
    return () => ro.disconnect();
  }, [el, width]);
  return narrow;
}

/** An open editor tab: a file, or one of the agent's edits. A tab not yet kept is replaced by the next file you open. */
interface Tab { key: string; path: string; edit?: number; patch?: string; kept: boolean }

const fileKey = (path: string) => 'f:' + path;

function stored(key: string, fallback: boolean): boolean {
  try { const v = localStorage.getItem(key); return v == null ? fallback : v === '1'; } catch { return fallback; }
}
function store(key: string, on: boolean) {
  try { localStorage.setItem(key, on ? '1' : '0'); } catch { /* private mode */ }
}

/** A question asked about a file from the Files tab, and its answer. */
export interface FileAnswer { id: number; path: string; line: number | null; question: string; answer?: string; error?: string }

/** Lines added and removed between two texts (a quick count for the list). */
function diffCount(before: string, after: string): { added: number; removed: number } {
  const a = before.split('\n'), b = after.split('\n');
  const inA = new Map<string, number>();
  for (const l of a) inA.set(l, (inA.get(l) ?? 0) + 1);
  let kept = 0;
  for (const l of b) { const n = inA.get(l) ?? 0; if (n > 0) { kept++; inA.set(l, n - 1); } }
  return { added: b.length - kept, removed: a.length - kept };
}

export function CodeTab({ project, findings, edits, changes, context, onContext, onRetest, onDiscuss, onPatch, openAt, answers = [], onDismissAnswer, onRunIt }: {
  project: string;
  findings: Finding[];
  edits: Action[];
  changes: number;
  context: RailContext | null;
  onContext: (c: RailContext) => void;
  onRetest: (f: Finding) => void;
  /** Talk about an issue, or ask for a patch for it (the person sends the request). */
  onDiscuss?: (f: Finding) => void;
  onPatch?: (f: Finding) => void;
  /** A file (and line) to open, asked for from elsewhere, e.g. a view's node. */
  openAt?: { path: string; line: number | null; nonce: number } | null;
  /** Questions asked about files here, answered without a run. */
  answers?: FileAnswer[];
  onDismissAnswer?: (id: number) => void;
  /** Hand a question to a full session run instead (it can test things). */
  onRunIt?: (a: FileAnswer) => void;
}) {
  const [entries, setEntries] = useState<FileEntry[] | null>(null);
  const [truncated, setTruncated] = useState(false);
  const [listError, setListError] = useState('');
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [tabs, setTabs] = useState<Tab[]>([]);
  const [active, setActive] = useState<string | null>(null);
  const [body, setBody] = useState<FileBody | null>(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [focus, setFocus] = useState<number | null>(null);
  const [modes, setModes] = useState<Record<string, ViewMode>>({});
  const [wrap, setWrap] = useState(() => stored('cn.wrap', true));
  const [copied, setCopied] = useState(false);
  const [treeW, setTreeW] = useStoredSize('cn.treeW', TREE_W, 180, 520);
  const [showTree, setShowTree] = useState(() => {
    try { return localStorage.getItem('cn.codeTree') !== 'hidden'; } catch { return true; }
  });
  const viewer = useRef<HTMLDivElement>(null);
  const rootRef = useRef<HTMLDivElement>(null);
  const narrow = useNarrow(rootRef, NARROW);
  // Narrow only: the list is showing in place of the open file.
  const [listUp, setListUp] = useState(false);
  const handled = useRef<number | null>(null);
  const cache = useRef(new Map<string, FileBody>());
  const want = useRef<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      const listing = await api.files(project);
      setEntries(listing.entries);
      setTruncated(listing.truncated);
      setListError('');
    } catch (e) { setListError((e as Error).message); }
  }, [project]);
  useEffect(() => { refresh(); }, [refresh, changes]);

  const located = useMemo(() => {
    const byFile = new Map<string, Array<{ f: Finding; line: number | null }>>();
    for (const f of findings) {
      const at = locate(f, entries ?? []);
      if (!at) continue;
      byFile.set(at.path, [...(byFile.get(at.path) ?? []), { f, line: at.line }]);
    }
    return byFile;
  }, [findings, entries]);

  const reveal = (path: string, self = false) => setOpen((prev) => {
    const next = new Set(prev);
    const parts = path.split('/');
    for (let i = 1; i < parts.length; i++) next.add(parts.slice(0, i).join('/'));
    if (self) next.add(path);
    return next;
  });

  // Open the folders that hold findings, once the listing arrives.
  useEffect(() => {
    if (!entries) return;
    for (const path of located.keys()) reveal(path);
  }, [entries, located]);

  const load = useCallback(async (path: string, fresh = false) => {
    want.current = path;
    const hit = !fresh && cache.current.get(path);
    if (hit) { setBody(hit); setError(''); setLoading(false); return; }
    setLoading(true);
    try {
      const b = await api.file(project, path);
      cache.current.set(path, b);
      if (want.current === path) { setBody(b); setError(''); }
    } catch (e) {
      if (want.current === path) { setBody(null); setError((e as Error).message); }
    } finally {
      if (want.current === path) setLoading(false);
    }
  }, [project]);

  /** Opens a file in the preview tab, or keeps it open when `keep` (a double click). */
  const openFile = (path: string, line: number | null = null, keep = false) => {
    const key = fileKey(path);
    setListUp(false);
    setFocus(line);
    setTabs((prev) => {
      const at = prev.findIndex((t) => t.key === key);
      if (at >= 0) return keep && !prev[at].kept ? prev.map((t, i) => (i === at ? { ...t, kept: true } : t)) : prev;
      const tab: Tab = { key, path, kept: keep };
      const preview = prev.findIndex((t) => !t.kept);
      if (preview >= 0) return prev.map((t, i) => (i === preview ? tab : t));
      return [...prev, tab];
    });
    setActive(key);
    load(path);
  };

  // Every patch the runs made, kept before and after (the server's record), with Undo.
  const [patches, setPatches] = useState<Patch[]>([]);
  const [undoNote, setUndoNote] = useState('');
  useEffect(() => { api.patches(project).then(setPatches, () => setPatches([])); }, [project, changes]);
  const patchId = (p: Patch) => `${p.run}:${p.seq}`;
  const openPatch = (p: Patch, keep = false) => {
    setListUp(false);
    const key = 'p:' + patchId(p);
    setTabs((prev) => {
      const at = prev.findIndex((t) => t.key === key);
      if (at >= 0) return keep ? prev.map((t, i) => (i === at ? { ...t, kept: true } : t)) : prev;
      const tab: Tab = { key, path: p.path, patch: patchId(p), kept: keep };
      const preview = prev.findIndex((t) => !t.kept);
      if (preview >= 0) return prev.map((t, i) => (i === preview ? tab : t));
      return [...prev, tab];
    });
    setActive(key);
  };
  const undoPatch = async (p: Patch) => {
    setUndoNote('');
    try {
      const done = await api.undoPatch(project, p.run, p.seq);
      setPatches((l) => l.map((x) => (patchId(x) === patchId(done) ? done : x)));
      setUndoNote(t('patches.undone'));
    } catch (e) { setUndoNote((e as Error).message); }
  };

  const openEdit = (a: Action, keep = false) => {
    if (a.detail?.kind !== 'diff') return;
    setListUp(false);
    const key = 'e:' + a.id;
    const path = a.detail.path;
    setTabs((prev) => {
      const at = prev.findIndex((t) => t.key === key);
      if (at >= 0) return keep ? prev.map((t, i) => (i === at ? { ...t, kept: true } : t)) : prev;
      const tab: Tab = { key, path, edit: a.id, kept: keep };
      const preview = prev.findIndex((t) => !t.kept);
      if (preview >= 0) return prev.map((t, i) => (i === preview ? tab : t));
      return [...prev, tab];
    });
    setActive(key);
  };

  const activeTab = tabs.find((t) => t.key === active) ?? null;
  const filePath = activeTab && activeTab.edit == null && activeTab.patch == null ? activeTab.path : null;

  const select = (t: Tab) => {
    setActive(t.key);
    setFocus(null);
    if (t.edit == null) load(t.path);
  };

  const close = (key: string) => {
    setTabs((prev) => {
      const at = prev.findIndex((t) => t.key === key);
      const next = prev.filter((t) => t.key !== key);
      if (key === active) {
        const neighbour = next[Math.min(at, next.length - 1)];
        setActive(neighbour?.key ?? null);
        if (neighbour && neighbour.edit == null) load(neighbour.path);
        else if (!neighbour) setBody(null);
      }
      return next;
    });
  };

  // The agent changed files: forget what was read and show the open file as it is now.
  useEffect(() => {
    cache.current.clear();
    if (filePath) load(filePath, true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [changes]);

  useEffect(() => {
    if (!openAt || !entries || handled.current === openAt.nonce) return;
    handled.current = openAt.nonce;
    const wanted = openAt.path.replace(/^\.?\//, '');
    const hit = entries.find((e) => !e.dir && (e.path === wanted || e.path.endsWith('/' + wanted) || wanted.endsWith('/' + e.path)));
    const path = hit?.path ?? wanted;
    reveal(path);
    openFile(path, openAt.line, true);
  }, [openAt, entries]);

  const here = useMemo(() => (filePath ? located.get(filePath) ?? [] : []), [located, filePath]);
  // Issues sit on their lines as a mark and a small tag; the card shows on hover.
  const issues = useMemo(() => {
    const m = new Map<number, LineIssue[]>();
    for (const { f, line } of here) {
      if (!line) continue;
      const short = (x: string | undefined, n: number) => (x && x.length > n ? x.slice(0, n) + '…' : x);
      m.set(line, [...(m.get(line) ?? []), {
        sev: severityOf(f.severity),
        title: f.title || t('session2.untitledFinding'),
        body: (
          <>
            {f.description && <span className="issue-text">{short(f.description, 320)}</span>}
            {f.remediation && <span className="issue-text"><b>{t('review.fix')}</b> {short(f.remediation, 240)}</span>}
            <span className="issue-actions">
              <button type="button" className="link-btn" onClick={() => onRetest(f)}>{t('session2.retest')}</button>
              {onDiscuss && <button type="button" className="link-btn" onClick={() => onDiscuss(f)}>{t('review.discuss')}</button>}
              {onPatch && <button type="button" className="link-btn" onClick={() => onPatch(f)}>{t('review.patch')}</button>}
            </span>
          </>
        ),
      }]);
    }
    return m;
  }, [here, onRetest, onDiscuss, onPatch]);
  const marks = useMemo(() => new Map<number, ReactNode>(), []);
  const loose = here.filter((h) => !h.line);

  const kind = body && filePath && body.path === filePath ? kindOf(body.path, body.binary) : null;
  const choices = kind ? MODES[kind] : [];
  const mode: ViewMode | null = filePath && kind
    ? (modes[filePath] && choices.includes(modes[filePath]) ? modes[filePath] : choices[0])
    : null;
  // Finding marks and line picks live in the source view: a marked line opens there.
  const markedLine = focus ?? (issues.size ? Math.min(...issues.keys()) : null);

  // Bring the first marked line into view when a file opens, not on every refresh.
  useEffect(() => {
    if (!body || loading || markedLine == null || mode !== 'source') return;
    viewer.current?.querySelector(`[data-line="${markedLine}"]`)?.scrollIntoView({ block: 'center' });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [body, loading, mode]);

  // A file opened at a line shows its source.
  useEffect(() => {
    if (focus != null && filePath && kind && MODES[kind].includes('source') && MODES[kind][0] !== 'source') {
      setModes((m) => ({ ...m, [filePath]: 'source' }));
    }
  }, [focus, filePath, kind]);

  const tree = useMemo(() => buildTree(entries ?? []), [entries]);
  // The person's files, and what runs made (`agent-output/`), shown apart.
  const [mine, output] = useMemo(() => {
    const out = tree.dirs.get(OUTPUT_DIR);
    const rest: Dir = { ...tree, dirs: new Map([...tree.dirs].filter(([name]) => name !== OUTPUT_DIR)) };
    return [rest, out ?? null] as const;
  }, [tree]);
  const mineEmpty = mine.dirs.size === 0 && mine.files.length === 0;
  const toggle = (path: string) => setOpen((prev) => {
    const next = new Set(prev);
    if (next.has(path)) next.delete(path); else next.add(path);
    return next;
  });

  const countIn = (prefix: string) => {
    let n = 0;
    for (const [path, list] of located) if (path.startsWith(prefix + '/')) n += list.length;
    return n;
  };

  const renderDir = (dir: Dir, depth: number): ReactNode[] => {
    const rows: ReactNode[] = [];
    for (const d of [...dir.dirs.values()].sort((a, b) => a.name.localeCompare(b.name))) {
      const isOpen = open.has(d.path);
      const n = isOpen ? 0 : countIn(d.path);
      rows.push(
        <button key={'d:' + d.path} type="button" className="node" style={{ paddingLeft: rem(12 + depth * 14) }}
                aria-expanded={isOpen} onClick={() => toggle(d.path)}>
          <Icon name={isOpen ? 'down' : 'chevron'} size={13} /><Icon name="folder" size={14} /><span className="nm">{d.name}</span>
          {n > 0 && <span className="f-count">{n}</span>}
        </button>,
      );
      if (isOpen) rows.push(...renderDir(d, depth + 1));
    }
    for (const f of [...dir.files].sort((a, b) => a.path.localeCompare(b.path))) {
      const n = located.get(f.path)?.length ?? 0;
      rows.push(
        <button key={'f:' + f.path} type="button" className="node" style={{ paddingLeft: rem(12 + depth * 14 + 19) }}
                title={f.path}
                aria-selected={filePath === f.path ? 'true' : undefined}
                onClick={() => openFile(f.path)} onDoubleClick={() => openFile(f.path, null, true)}>
          <Icon name={fileIcon(f.path)} size={14} /><span className="nm">{f.path.split('/').pop()}</span>
          {n > 0 ? <span className="f-count">{n}</span> : <span className="sz">{bytes(f.size)}</span>}
        </button>,
      );
    }
    return rows;
  };

  const edit = activeTab?.edit != null ? edits.find((a) => a.id === activeTab.edit) : undefined;
  const diff = edit?.detail?.kind === 'diff' ? edit.detail : null;
  const openedPatch = activeTab?.patch ? patches.find((p) => patchId(p) === activeTab.patch) ?? null : null;
  const toggleTree = () => {
    if (narrow) { setListUp((v) => !v); return; }
    setShowTree((v) => {
      try { localStorage.setItem('cn.codeTree', v ? 'hidden' : 'shown'); } catch { /* private mode */ }
      return !v;
    });
  };
  const textual = kind != null && kind !== 'image' && kind !== 'pdf' && kind !== 'binary';
  const copy = async () => {
    if (!body) return;
    try { await navigator.clipboard.writeText(body.content); setCopied(true); setTimeout(() => setCopied(false), 1500); }
    catch { /* clipboard refused */ }
  };
  const [saveError, setSaveError] = useState('');
  const save = () => {
    if (!filePath) return;
    setSaveError('');
    downloadFile(project, filePath).catch((e) => setSaveError((e as Error).message));
  };

  const crumbs = (path: string) => {
    const parts = path.split('/');
    return (
      <nav className="crumbs" aria-label={t('session2.filePath')}>
        {parts.map((p, i) => {
          const last = i === parts.length - 1;
          const upto = parts.slice(0, i + 1).join('/');
          return (
            <span key={i} className="crumb">
              {last
                ? <span className="here">{p}</span>
                : <button type="button" className="link-btn" title={t('session2.showInList', { path: upto })}
                          onClick={() => { reveal(upto, true); if (narrow) setListUp(true); else if (!showTree) toggleTree(); }}>{p}</button>}
              {!last && <span className="sep" aria-hidden="true">/</span>}
            </span>
          );
        })}
      </nav>
    );
  };

  // Wide: the list beside the file (if shown). Narrow: one at a time, the list
  // whenever no file is open.
  const listShown = narrow ? (listUp || !activeTab) : showTree;
  const fileShown = !narrow || !listShown;

  return (
    <div ref={rootRef} className={'code-tab' + (listShown && !narrow ? '' : ' no-tree') + (activeTab ? '' : ' idle') + (narrow ? ' narrow' : '')}
         style={{ ['--tree-w' as string]: `${rem(treeW)}` }}>
      {listShown && (
      <section className="card list-card code-files">
        <Grip edge="right" value={treeW} onChange={setTreeW} reset={TREE_W} label={t('session2.resizeList')} />
        <div className="card-head">
          <h2><Icon name="folder" size={15} />{t('session2.workspace')}</h2><span className="spacer" />
          <button className="icon-btn" type="button" aria-label={t('session2.refreshFiles')} title={t('session2.refresh')} onClick={refresh}><Icon name="refresh" size={15} /></button>
          {narrow && activeTab && (
            <button className="btn outline small" type="button" onClick={() => setListUp(false)} title={activeTab.path}>
              <Icon name={fileIcon(activeTab.path)} size={14} /><span className="back-name">{activeTab.path.split('/').pop()}</span><Icon name="arrow" size={13} />
            </button>
          )}
        </div>
        <div className="list tree">
          {patches.length > 0 && (
            <>
              <p className="tree-label">{t('patches.title')}</p>
              {patches.map((p) => {
                const lines = diffCount(p.before ?? '', p.after ?? '');
                return (
                  <button key={patchId(p)} type="button" className={'node' + (p.undone ? ' undone' : '')} title={p.path}
                          aria-selected={activeTab?.patch === patchId(p) ? 'true' : undefined}
                          onClick={() => openPatch(p)} onDoubleClick={() => openPatch(p, true)}>
                    <Icon name="code" size={14} /><span className="nm">{p.path.split('/').pop()}</span>
                    <span className="sz">{p.undone ? <span className="hint">{t('patches.undoneShort')}</span> : <><span className="add-t">+{lines.added}</span> <span className="bad-t">−{lines.removed}</span></>}</span>
                  </button>
                );
              })}
            </>
          )}
          {patches.length === 0 && edits.length > 0 && (
            <>
              <p className="tree-label">{t('session2.changedByAgent')}</p>
              {edits.map((a) => a.detail?.kind === 'diff' && (
                <button key={a.id} type="button" className="node" title={a.detail.path}
                        aria-selected={activeTab?.edit === a.id ? 'true' : undefined}
                        onClick={() => openEdit(a)} onDoubleClick={() => openEdit(a, true)}>
                  <Icon name="code" size={14} /><span className="nm">{a.detail.path.split('/').pop()}</span>
                  <span className="sz"><span className="add-t">+{a.added}</span> <span className="bad-t">−{a.removed}</span></span>
                </button>
              ))}
            </>
          )}
          {entries === null && !listError && <SkeletonList label={t('session2.loadingFiles')} />}
          {listError && <div className="notice">{listError}</div>}
          {entries?.length === 0 && <div className="empty">{t('session2.workspaceEmpty')}</div>}
          {!mineEmpty && <p className="tree-label">{t('session2.yourFiles')}</p>}
          {renderDir(mine, 0)}
          {output && <p className="tree-label">{t('session2.agentOutput')}</p>}
          {output && renderDir(output, 0)}
          {truncated && <p className="hint" style={{ padding: '0.5rem 0.75rem' }}>{t('session2.onlyFirstEntries')}</p>}
        </div>
      </section>
      )}

      {fileShown && (
      <section className="card code-editor" ref={viewer}>
        <div className="file-tabs" role="tablist" aria-label={t('session2.openFiles')}>
          <button type="button" className="icon-btn sm tree-toggle" aria-pressed={narrow ? listShown : showTree}
                  aria-label={(narrow ? listShown : showTree) ? t('session2.hideList') : t('session2.showList')}
                  title={(narrow ? listShown : showTree) ? t('session2.hideList') : t('session2.showList')} onClick={toggleTree}>
            <Icon name="folder" size={14} />
          </button>
          {tabs.map((tb) => (
            <div key={tb.key} className={'file-tab' + (tb.kept ? '' : ' preview')} role="presentation"
                 onAuxClick={(e) => { if (e.button === 1) close(tb.key); }}>
              <button type="button" role="tab" aria-selected={tb.key === active} title={tb.kept ? tb.path : t('session2.previewTab', { path: tb.path })}
                      onClick={() => select(tb)} onDoubleClick={() => setTabs((p) => p.map((x) => (x.key === tb.key ? { ...x, kept: true } : x)))}>
                <Icon name={tb.edit != null ? 'code' : fileIcon(tb.path)} size={13} />
                <span className="nm">{tb.path.split('/').pop()}</span>
                {tb.edit != null && <span className="tag">{t('session2.changesTag')}</span>}
              </button>
              <button type="button" className="x" aria-label={t('session2.closeFile', { name: tb.path.split('/').pop() ?? '' })} onClick={() => close(tb.key)}>
                <Icon name="close" size={12} />
              </button>
            </div>
          ))}
        </div>

        {!activeTab && (
          <div className="empty">
            <Icon name="file" size={22} />
            <strong>{t('session2.pickFile')}</strong>
            {located.size > 0 ? t('session2.pickFileHintFindings') : t('session2.pickFileHint')}
          </div>
        )}

        {diff && (
          <>
            <div className="file-bar">
              {crumbs(diff.path)}
              <span className="chip add">+{edit!.added}</span><span className="chip del">−{edit!.removed}</span>
            </div>
            {edit!.goal && <p className="hint file-goal">{t('session2.goal', { goal: edit!.goal })}</p>}
            <div className="code-body"><DiffView before={diff.old} after={diff.new} path={diff.path} /></div>
          </>
        )}

        {openedPatch && (
          <>
            <div className="file-bar">
              {crumbs(openedPatch.path)}
              {openedPatch.before == null && <span className="chip add">{t('patches.newFile')}</span>}
              {openedPatch.undone && <span className="chip">{t('patches.undoneShort')}</span>}
              <span className="hint">{new Date(openedPatch.time * 1000).toLocaleString()}</span>
              <span className="spacer" />
              {undoNote && <span className="hint">{undoNote}</span>}
              {!openedPatch.undone && openedPatch.after != null && (
                <button type="button" className="btn outline small" onClick={() => void undoPatch(openedPatch)}>{t('patches.undo')}</button>
              )}
            </div>
            <div className="code-body">
              {openedPatch.after == null
                ? <p className="hint" style={{ padding: '0.75rem' }}>{t('patches.tooBig')}</p>
                : <DiffView before={openedPatch.before ?? ''} after={openedPatch.after} path={openedPatch.path} />}
            </div>
          </>
        )}

        {filePath && (
          <>
            <div className="file-bar">
              {crumbs(filePath)}
              {body && body.path === filePath && <span className="hint">{bytes(body.size)}</span>}
              {here.length > 0 && <span className="chip bad-t">{here.length === 1 ? t('session2.findingOne', { n: here.length }) : t('session2.findingOther', { n: here.length })}</span>}
              <span className="spacer" />
              {choices.length > 1 && mode && (
                <div className="seg sm" role="group" aria-label={t('session2.viewAs')}>
                  {choices.map((m) => (
                    <button key={m} type="button" aria-pressed={mode === m} onClick={() => setModes((x) => ({ ...x, [filePath]: m }))}>
                      {MODE_LABEL[m]}
                    </button>
                  ))}
                </div>
              )}
              {textual && (
                <button type="button" className="icon-btn sm" aria-pressed={wrap} aria-label={t('session2.wrapLines')} title={t('session2.wrapLines')}
                        onClick={() => setWrap((w) => { store('cn.wrap', !w); return !w; })}>
                  <Icon name="wrap" size={14} />
                </button>
              )}
              {textual && (
                <button type="button" className="icon-btn sm" aria-label={copied ? t('session2.copied') : t('session2.copyFile')} title={copied ? t('session2.copied') : t('session2.copy')} onClick={copy}>
                  <Icon name={copied ? 'ok' : 'copy'} size={14} />
                </button>
              )}
              <button type="button" className="icon-btn sm" aria-label={t('session2.downloadFile')} title={t('session2.download')} onClick={save}>
                <Icon name="download" size={14} />
              </button>
              <button type="button" className="btn outline small" title={t('session2.askTitle')}
                      aria-label={t('session2.askAbout')}
                      aria-pressed={context?.path === filePath}
                      onClick={() => onContext({ path: filePath, line: context?.path === filePath ? context.line : null })}>
                <Icon name="agent" size={14} /><span className="ask-label">{t('session2.askAbout')}</span>
              </button>
            </div>
            {body?.truncated && body.path === filePath && kind !== 'image' && kind !== 'pdf' && (
              <p className="hint file-goal">{t('session2.only512')}</p>
            )}
            {saveError && <div className="notice file-goal">{saveError}</div>}
            {answers.some((a) => a.path === filePath) && <div className="file-answers">
            {answers.filter((a) => a.path === filePath).map((a) => (
              <div key={a.id} className="file-answer" role="status">
                <div className="file-answer-q"><Icon name="agent" size={13} /><b>{a.question}</b>
                  {a.line != null && <span className="hint">{t('session2.lineN', { n: a.line })}</span>}
                  <span className="spacer" />
                  {onDismissAnswer && <button type="button" className="icon-btn xs" aria-label={t('session2.dismiss')} onClick={() => onDismissAnswer(a.id)}><Icon name="close" size={12} /></button>}
                </div>
                {a.answer ? <div className="file-answer-a"><Markdown source={a.answer} /></div>
                  : a.error ? <p className="hint bad-t">{a.error}</p>
                  : <p className="hint"><Icon name="wait" size={12} spin />{t('session2.answering')}</p>}
                {a.answer && onRunIt && (
                  <button type="button" className="link-btn" onClick={() => onRunIt(a)}>{t('session2.runItInSession')}</button>
                )}
              </div>
            ))}
            </div>}
            <div className={'code-body' + (kind === 'markdown' && mode === 'preview' ? ' doc' : '')}>
              {loose.map(({ f }, i) => (
                <div key={i} className={'code-mark sev-' + severityOf(f.severity)}>
                  <span className="sev">{severityOf(f.severity)}</span>
                  <span className="t">{f.title || t('session2.untitledFinding')}</span>
                  <button type="button" className="link-btn" onClick={() => onRetest(f)}>{t('session2.retest')}</button>
                </div>
              ))}
              {loading && !body && <SkeletonLines rows={12} label={t('session2.openingFile')} />}
              {error && <div className="notice">{error}</div>}
              {body && kind && mode && body.path === filePath && (
                <FileViewer project={project} body={body} kind={kind} mode={mode} wrap={wrap}
                            marks={marks} issues={issues}
                            selected={focus ?? (context?.path === filePath ? context.line : null)}
                            onLine={(line) => { setFocus(null); onContext({ path: filePath, line }); }} />
              )}
            </div>
          </>
        )}
      </section>
      )}
    </div>
  );
}
