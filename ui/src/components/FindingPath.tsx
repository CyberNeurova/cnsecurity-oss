import { useEffect, useState } from 'react';
import { api } from '../api/client';
import type { PathStep } from '../api/types';
import { t } from '../lib/i18n';
import { FileRef } from './FileRef';

/** A path's file as the project names it: agents in the sandbox may write
 * "/workspace/<project>/app.py" or "./app.py" for the project's "app.py". */
export function projectPath(file: string, project: string): string {
  let f = file.trim().replace(/\\/g, '/');
  for (const prefix of [`/workspace/${project}/`, '/workspace/']) {
    if (f.startsWith(prefix)) { f = f.slice(prefix.length); break; }
  }
  return f.replace(/^\.\//, '');
}

/** Lines of context: one either side, two around the sink. */
const around = (role: string) => (role === 'sink' ? 2 : 1);

/** How a finding flows through the code: each step with its few lines, the
 * line itself marked (in red for the sink). Read from the project's files. */
export function FindingPath({ project, path }: { project: string; path: PathStep[] }) {
  const [files, setFiles] = useState<Record<string, string[] | 'missing'>>({});
  const wanted = [...new Set(path.map((s) => projectPath(s.file, project)))];

  useEffect(() => {
    let live = true;
    for (const f of wanted) {
      if (files[f]) continue;
      api.file(project, f).then(
        (b) => { if (live) setFiles((m) => ({ ...m, [f]: b.binary ? 'missing' : b.content.split('\n') })); },
        () => { if (live) setFiles((m) => ({ ...m, [f]: 'missing' })); },
      );
    }
    return () => { live = false; };
    // The steps' files, not the cache, decide what to load.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [project, wanted.join('\n')]);

  return (
    <div className="fpath">
      {path.map((s, i) => {
        const file = projectPath(s.file, project);
        const lines = files[file];
        const pad = around(s.role);
        const from = Math.max(1, s.line - pad);
        const shown = Array.isArray(lines) ? lines.slice(from - 1, s.line + pad).map((text, k) => ({ n: from + k, text })) : [];
        return (
          <div key={i} className={'fpath-step ' + s.role}>
            <p className="fpath-head">
              <b className="fpath-role">{t(`path.${s.role === 'source' || s.role === 'sink' ? s.role : 'step'}` as Parameters<typeof t>[0])}</b>
              {s.label && <code className="fpath-label">{s.label}</code>}
              <FileRef path={file} line={s.line}><span className="fpath-at">{file}:{s.line}</span></FileRef>
            </p>
            {lines === undefined ? <div className="fpath-code sk-lines" aria-hidden="true" />
              : lines === 'missing' || shown.length === 0 ? <p className="fpath-missing">{t('path.noFile')}</p>
              : (
                <pre className="fpath-code">
                  {shown.map((l) => (
                    <span key={l.n} className={'fpath-line' + (l.n === s.line ? ' on' : '')}>
                      <span className="fpath-n">{l.n}</span>{l.text || ' '}{'\n'}
                    </span>
                  ))}
                </pre>
              )}
          </div>
        );
      })}
    </div>
  );
}
