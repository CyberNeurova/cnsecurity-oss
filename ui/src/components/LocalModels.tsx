import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { api } from '../api/client';
import type { LocalFit, LocalModels as Info } from '../api/types';
import { t } from '../lib/i18n';
import { Icon } from './Icon';
import { SkeletonLines } from './Skeleton';

const gb = (n: number) => `${(n / 1e9).toFixed(n >= 1e11 ? 0 : 1)} GB`;

function FitBadge({ fit }: { fit: LocalFit }) {
  const text = fit === 'gpu' ? t('lm.fitGpu') : fit === 'slow' ? t('lm.fitSlow') : t('lm.fitNo');
  return <span className={'acct-status ' + (fit === 'gpu' ? 'ok' : fit === 'slow' ? 'muted' : 'warn')}><span className="dot" />{text}</span>;
}

/** Models on this computer: what it can run, what is here, and downloads. */
export function LocalModels({ onChanged }: { onChanged: () => void }) {
  const [info, setInfo] = useState<Info | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState('');
  const [name, setName] = useState('');
  const [found, setFound] = useState<{ name: string; size: number; fit: LocalFit; problem: string | null } | null>(null);
  const [confirm, setConfirm] = useState('');

  const load = useCallback(() => api.localModels().then(setInfo, (e) => setError((e as Error).message)), []);
  useEffect(() => { load(); }, [load]);
  const pulling = !!info?.pulls?.some((p) => p.state === 'downloading');
  useEffect(() => {
    if (!pulling) return;
    const timer = window.setInterval(load, 2000);
    return () => window.clearInterval(timer);
  }, [pulling, load]);

  const act = async (what: string, f: () => Promise<unknown>) => {
    setBusy(what);
    setError('');
    try { await f(); onChanged(); } catch (e) { setError((e as Error).message); }
    await load();
    setBusy('');
  };
  const look = async (e: FormEvent) => {
    e.preventDefault();
    setBusy('check');
    setError('');
    setFound(null);
    try { setFound(await api.checkLocalModel(name.trim())); } catch (err) { setError((err as Error).message); }
    setBusy('');
  };
  const download = (n: string) => act('pull ' + n, async () => { await api.pullLocalModel(n); setFound(null); setName(''); });

  if (!info) return error ? <div className="notice" role="alert">{error}</div> : <SkeletonLines rows={4} label={t('lm.loading')} />;
  if (!info.enabled) return <p className="hint">{t('lm.onlyLocal')}</p>;
  const hw = info.hardware;
  const { ollama, lmstudio } = info;

  return (
    <div className="lm">
      <p className="hint">
        {t('lm.hardware', { ram: gb(hw.ram), disk: gb(hw.disk_free) })}{' '}
        {hw.vram > 0 ? t('lm.gpu', { name: hw.gpu ?? '', vram: gb(hw.vram) }) : t('lm.noGpu')}
      </p>
      {error && <div className="notice" role="alert">{error}</div>}

      <div className="acct-list">
        <div className="acct-row">
          <div className="acct-main"><b>Ollama</b><span className="hint">{t('lm.ollamaAbout')}</span></div>
          <span className={'acct-status ' + (ollama.running ? 'ok' : 'muted')}><span className="dot" />{ollama.running ? t('lm.running') : ollama.installed ? t('lm.notRunning') : t('lm.notInstalled')}</span>
          <div className="acct-btns">
            {!ollama.installed && <a className="link-btn" href={ollama.download} target="_blank" rel="noreferrer">{t('lm.get')}</a>}
            {ollama.installed && !ollama.running && <button type="button" className="link-btn" disabled={!!busy} onClick={() => act('start', api.startOllama)}>{busy === 'start' ? t('lm.starting') : t('lm.start')}</button>}
            <button type="button" className="link-btn" disabled={!!busy} onClick={() => act('load', load)}>{t('lm.refresh')}</button>
          </div>
        </div>
        <div className="acct-row">
          <div className="acct-main"><b>LM Studio</b><span className="hint">{t('lm.lmAbout')}</span></div>
          <span className={'acct-status ' + (lmstudio.running ? 'ok' : 'muted')}><span className="dot" />{lmstudio.running ? t('lm.running') : lmstudio.installed ? t('lm.notRunning') : t('lm.notInstalled')}</span>
          <div className="acct-btns">
            {!lmstudio.installed && <a className="link-btn" href={lmstudio.download} target="_blank" rel="noreferrer">{t('lm.get')}</a>}
            {lmstudio.running && <button type="button" className="link-btn" disabled={!!busy} onClick={() => act('lms', api.connectLmStudio)}>{t('lm.connect')}</button>}
          </div>
        </div>
      </div>

      {info.pulls.filter((p) => p.state !== 'done').map((p) => (
        <div key={p.name} className="lm-pull">
          <div className="acct-main"><b>{p.name}</b>
            <span className="hint">{p.state === 'failed' ? p.error : t('lm.pulling', { got: gb(p.got), total: gb(p.total) })}</span></div>
          {p.state === 'downloading'
            ? <><progress value={p.got} max={p.total} aria-label={p.name} /><button type="button" className="link-btn" onClick={() => act('stop', () => api.cancelLocalModel(p.name))}>{t('lm.stop')}</button></>
            : <button type="button" className="link-btn" onClick={() => download(p.name)}>{t('lm.again')}</button>}
        </div>
      ))}

      {ollama.running && info.models.length > 0 && <>
        <h4>{t('lm.here')}</h4>
        <div className="acct-list">
          {info.models.map((m) => (
            <div key={m.name} className="acct-row">
              <div className="acct-main"><b title={m.name}>{m.label ?? m.name}</b>
                <span className="hint">{gb(m.size)}{m.window ? ` · ${t('lm.ready', { size: Math.round(m.window / 1024) + 'K' })}` : !m.tools ? ` · ${t('lm.noTools')}` : ''}</span></div>
              <FitBadge fit={m.fit} />
              <div className="acct-btns">
                {m.tools && m.fit !== 'no' && <button type="button" className="link-btn" disabled={!!busy} onClick={() => act('use ' + m.name, () => api.useLocalModel(m.name))}>
                  {busy === 'use ' + m.name ? t('lm.settingUp') : m.window ? t('lm.setUpAgain') : t('lm.use')}</button>}
                {confirm === m.name
                  ? <><button type="button" className="link-btn bad-t" disabled={!!busy} onClick={() => { setConfirm(''); act('rm', () => api.removeLocalModel(m.name)); }}>{t('lm.deleteSure', { name: m.name })}</button>
                      <button type="button" className="link-btn" onClick={() => setConfirm('')}>{t('settings.keep')}</button></>
                  : <button type="button" className="link-btn" disabled={!!busy} onClick={() => setConfirm(m.name)}>{t('lm.delete')}</button>}
              </div>
            </div>
          ))}
        </div>
      </>}

      <h4>{t('lm.download')}</h4>
      <form className="lm-find" onSubmit={look}>
        <input value={name} onChange={(e) => { setName(e.target.value); setFound(null); }} placeholder="qwen3:8b" aria-label={t('lm.nameLabel')} spellCheck={false} autoComplete="off" />
        <button type="submit" className="btn small outline" disabled={!!busy || !name.trim()}>{busy === 'check' ? t('settings.checking') : t('lm.check')}</button>
        <a className="link-btn" href="https://ollama.com/search?c=tools" target="_blank" rel="noreferrer">{t('lm.browse')}</a>
        <a className="link-btn" href="https://huggingface.co/cyberneurova" target="_blank" rel="noreferrer">CyberNeurova</a>
      </form>
      {found && (
        <div className="acct-list"><div className="acct-row">
          <div className="acct-main"><b>{found.name}</b><span className="hint">{found.problem ?? gb(found.size)}</span></div>
          <FitBadge fit={found.fit} />
          <div className="acct-btns"><button type="button" className="btn small" disabled={!!busy || pulling || !!found.problem || !ollama.running} onClick={() => download(found.name)}><Icon name="download" size={13} />{t('lm.downloadIt')}</button></div>
        </div></div>
      )}
      <div className="acct-list">
        {info.ideas.map((m) => (
          <div key={m.name} className="acct-row">
            <div className="acct-main"><b title={m.name}>{m.label ?? m.name}</b><span className="hint">{gb(m.size)} · {m.about}</span></div>
            <FitBadge fit={m.fit} />
            <div className="acct-btns">{m.fit !== 'no' && (
              <button type="button" className="link-btn" disabled={!!busy || pulling || !ollama.running} title={ollama.running ? undefined : t('lm.startFirst')} onClick={() => download(m.name)}>{t('lm.downloadIt')}</button>
            )}</div>
          </div>
        ))}
      </div>
      <p className="hint">{t('lm.note')}</p>
    </div>
  );
}
