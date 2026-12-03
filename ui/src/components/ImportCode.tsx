import { useEffect, useRef, useState, type DragEvent, type FormEvent } from 'react';
import { api } from '../api/client';
import { t } from '../lib/i18n';
import { Icon } from './Icon';

type How = 'git' | 'zip';

/** The project imported in this page visit, so its first session starts pointed at the code. */
export const lastImport = { name: '' };

const mb = (n: number) =>
  n >= 1 << 30 ? `${(n / (1 << 30)).toFixed(1)} GB` : n >= 1 << 20 ? `${(n / (1 << 20)).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`;

/** Bring code in as a new project: clone a public repository, or upload a zip. */
export function ImportCode({ onImported }: { onImported: (name: string) => void }) {
  const [how, setHow] = useState<How>('git');
  const [url, setUrl] = useState('');
  const [branch, setBranch] = useState('');
  const [name, setName] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [dragging, setDragging] = useState(false);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<number | null>(null);
  const [elapsed, setElapsed] = useState(0);
  const [error, setError] = useState('');
  const picker = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!busy) return;
    setElapsed(0);
    const t = window.setInterval(() => setElapsed((s) => s + 1), 1000);
    return () => window.clearInterval(t);
  }, [busy]);

  const pick = (f: File | undefined) => {
    if (!f) return;
    if (!/\.zip$/i.test(f.name)) { setError(t('projects.errNotZip')); return; }
    setError('');
    setFile(f);
  };

  const onDrop = (e: DragEvent) => {
    e.preventDefault();
    setDragging(false);
    if (!busy) pick(e.dataTransfer.files[0]);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (how === 'git' && !url.trim()) return setError(t('projects.errNoRepo'));
    if (how === 'zip' && !file) return setError(t('projects.errNoZip'));
    setError('');
    setBusy(true);
    setProgress(how === 'zip' ? 0 : null);
    try {
      const done = how === 'git'
        ? await api.importGit(url.trim(), name.trim(), branch.trim())
        : await api.importZip(file!, name.trim(), setProgress);
      lastImport.name = done.project.name;
      onImported(done.project.name);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
      setProgress(null);
    }
  };

  const status = how === 'zip' && progress !== null && progress < 1
    ? t('projects.uploading', { pct: Math.round(progress * 100) })
    : how === 'zip' ? t('projects.unpacking') : t('projects.cloning', { s: elapsed });

  const dropText = t('projects.dropZip', { choose: '\u0001' }).split('\u0001');

  return (
    <form className="card import-card" onSubmit={submit} noValidate>
      <div className="card-head">
        <h2><Icon name="code" size={15} />{t('projects.importCode')}</h2>
        <span className="spacer" />
        <div className="seg sm" role="group" aria-label={t('projects.howToImport')}>
          <button type="button" aria-pressed={how === 'git'} disabled={busy} onClick={() => { setHow('git'); setError(''); }}>{t('projects.cloneFromUrl')}</button>
          <button type="button" aria-pressed={how === 'zip'} disabled={busy} onClick={() => { setHow('zip'); setError(''); }}>{t('projects.uploadZip')}</button>
        </div>
      </div>

      <div className="import-body">
        {how === 'git' ? (
          <>
            <label className="field">
              <span>{t('projects.repoAddress')}</span>
              <input value={url} onChange={(e) => setUrl(e.target.value)} disabled={busy} inputMode="url"
                     placeholder="https://github.com/owner/repo" autoComplete="off" spellCheck={false} />
            </label>
            <div className="import-row">
              <label className="field">
                <span>{t('projects.branchOrTag')} <small>{t('projects.optional')}</small></span>
                <input value={branch} onChange={(e) => setBranch(e.target.value)} disabled={busy}
                       placeholder={t('projects.defaultBranch')} autoComplete="off" spellCheck={false} />
              </label>
              <label className="field">
                <span>{t('projects.projectName')} <small>{t('projects.optional')}</small></span>
                <input value={name} onChange={(e) => setName(e.target.value)} disabled={busy}
                       placeholder={t('projects.namedAfterRepo')} autoComplete="off" spellCheck={false} />
              </label>
            </div>
          </>
        ) : (
          <>
            <div className={'drop' + (dragging ? ' over' : '') + (file ? ' has' : '')}
                 onDragOver={(e) => { e.preventDefault(); if (!busy) setDragging(true); }}
                 onDragLeave={() => setDragging(false)} onDrop={onDrop}>
              <input ref={picker} type="file" accept=".zip,application/zip" hidden
                     onChange={(e) => { pick(e.target.files?.[0]); e.target.value = ''; }} />
              {file ? (
                <>
                  <Icon name="file" size={18} />
                  <span className="drop-name">{file.name}</span>
                  <span className="hint">{mb(file.size)}</span>
                  {!busy && <button type="button" className="link-btn" onClick={() => setFile(null)}>{t('projects.remove')}</button>}
                </>
              ) : (
                <>
                  <Icon name="folder" size={18} />
                  <span>{dropText[0]}<button type="button" className="link-btn" onClick={() => picker.current?.click()}>{t('projects.chooseOne')}</button>{dropText[1]}</span>
                  <span className="hint">{t('projects.zipHint')}</span>
                </>
              )}
            </div>
            <label className="field">
              <span>{t('projects.projectName')} <small>{t('projects.optional')}</small></span>
              <input value={name} onChange={(e) => setName(e.target.value)} disabled={busy}
                     placeholder={t('projects.namedAfterFile')} autoComplete="off" spellCheck={false} />
            </label>
          </>
        )}

        {busy && progress !== null && (
          <div className="bar" role="progressbar" aria-valuenow={Math.round(progress * 100)} aria-valuemin={0} aria-valuemax={100}>
            <i style={{ width: `${Math.round(progress * 100)}%` }} />
          </div>
        )}
        {error && <div className="notice" role="alert">{error}</div>}

        <div className="import-foot">
          <p className="hint">
            {how === 'git'
              ? t('projects.gitFoot')
              : t('projects.zipFoot')}
            {' '}{t('projects.onlyAllowed')}
          </p>
          <button className="btn" type="submit" disabled={busy}>
            {busy ? <><Icon name="wait" size={14} spin />{status}</> : <>{how === 'git' ? t('projects.clone') : t('projects.upload')}<Icon name="arrow" size={15} /></>}
          </button>
        </div>
      </div>
    </form>
  );
}
