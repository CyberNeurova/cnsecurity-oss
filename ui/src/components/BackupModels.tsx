import { useEffect, useState } from 'react';
import { api } from '../api/client';
import type { ModelsList } from '../api/types';
import { t } from '../lib/i18n';
import { settings } from '../lib/settings';
import { Icon } from './Icon';
import { ModelSelect } from './ModelSelect';

const MAX = 3;

/** A model's name for this list: a CyberNeurova one by its name, a provider one by its key. */
function nameOf(list: ModelsList | null, value: string): string {
  const ours = list?.cyberneurova.find((m) => m.id === value);
  if (ours) return ours.name;
  for (const p of list?.providers ?? []) {
    const m = p.models.find((x) => x.key === value);
    if (m) return `${m.name || m.id} · ${p.provider_name}`;
  }
  return value;
}

/**
 * Settings → Models & keys: models a run moves on to, in order, when its own
 * fails (down, overloaded, a refused key). Kept on this device and sent with
 * each run; never chosen, the server's own backups apply.
 */
export function BackupModels() {
  const [list, setList] = useState<ModelsList | null>(null);
  const [chosen, setChosen] = useState<string[] | null>(settings.fallbacks);
  useEffect(() => { api.models().then(setList, () => {}); }, []);
  const save = (v: string[] | null) => { settings.setFallbacks(v); setChosen(v); };
  const items = chosen ?? [];

  return (
    <div className="set-sub">
      <h4>{t('projects.ifModelFails')}</h4>
      <p className="hint">
        {t('projects.backupsHint')}
        {chosen === null && ' ' + t('projects.backupsNone')}
      </p>
      {items.length > 0 && (
        <ol className="bk-list">
          {items.map((v, i) => (
            <li key={v}>
              <span>{nameOf(list, v)}</span>
              <button type="button" className="link-btn" onClick={() => save(items.filter((x) => x !== v))} aria-label={t('projects.removeModel', { name: nameOf(list, v) })}>
                <Icon name="close" size={12} />
              </button>
              {i > 0 && (
                <button type="button" className="link-btn" onClick={() => { const n = [...items]; [n[i - 1], n[i]] = [n[i], n[i - 1]]; save(n); }}
                        aria-label={t('projects.tryEarlier', { name: nameOf(list, v) })}>{t('projects.up')}</button>
              )}
            </li>
          ))}
        </ol>
      )}
      <div className="bk-add">
        {items.length < MAX && (
          <ModelSelect key={items.join(',')} value="" label={items.length ? t('projects.then') : t('projects.backup')} placeholder={t('projects.addBackup')} onChange={(v) => {
            const pick = v ?? list?.default;
            if (pick && !items.includes(pick)) save([...items, pick]);
          }} />
        )}
        {chosen !== null && (
          <button type="button" className="link-btn" onClick={() => save(null)}>{t('projects.useServerBackups')}</button>
        )}
        {chosen === null && (
          <button type="button" className="link-btn" onClick={() => save([])}>{t('projects.noBackups')}</button>
        )}
      </div>
    </div>
  );
}
