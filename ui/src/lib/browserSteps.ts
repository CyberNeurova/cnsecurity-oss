import type { Action } from '../state/mission';
import { t } from './i18n';

export function hostOf(url: string): string {
  try { return new URL(url).hostname; } catch { return url; }
}

/** What a `Browser` action did, in a few words. */
export function describeBrowserStep(a: Action): string {
  const d = a.detail;
  if (d?.kind === 'site') return d.title ? t('steps.opened', { what: d.title }) : t('steps.openedHost', { host: hostOf(d.url) });
  if (d?.kind === 'image') return t('steps.screenshot');
  if (d?.kind === 'listing') return d.target;
  if (d?.kind === 'error') return d.message.split('\n')[0].slice(0, 120);
  if (a.label) return a.label;
  if (a.target) return a.target;
  return a.state === 'run' ? t('steps.browserWorking') : a.state === 'bad' ? t('steps.browserFailed') : t('steps.browserStep');
}
