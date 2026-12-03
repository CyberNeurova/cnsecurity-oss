import type { IconName } from '../components/Icon';
import type { RunModeId, TurnStatus } from '../api/types';
import { t } from './i18n';

/** What waits for a person, in the order the picker shows them. */
export const RUN_MODES: Array<{ id: RunModeId; readonly label: string; readonly hint: string }> = [
  { id: 'autonomous', get label() { return t('projects.runAutonomous'); }, get hint() { return t('projects.runAutonomousHint'); } },
  { id: 'critical-edits', get label() { return t('patches.runCritical'); }, get hint() { return t('patches.runCriticalHint'); } },
  { id: 'auto', get label() { return t('projects.runRisky'); }, get hint() { return t('projects.runRiskyHint'); } },
  { id: 'ask', get label() { return t('projects.runEvery'); }, get hint() { return t('projects.runEveryHint'); } },
  { id: 'manual-edit', get label() { return t('projects.runEdits'); }, get hint() { return t('projects.runEditsHint'); } },
  { id: 'plan', get label() { return t('projects.runPlan'); }, get hint() { return t('projects.runPlanHint'); } },
];

export function runModeLabel(id: string | undefined): string {
  return RUN_MODES.find((m) => m.id === (id || 'autonomous'))?.label ?? t('projects.runAutonomous');
}

export const MODE_ICON: Record<string, IconName> = { security: 'shield', offensive: 'shield', defensive: 'shield', research: 'flask' };

/** Offensive and defensive sessions are both Security testing, as people see them. */
export const asShownMode = (m: string | undefined | null): 'security' | 'research' | '' =>
  m === 'research' ? 'research' : m === 'offensive' || m === 'defensive' || m === 'security' ? 'security' : '';

export const STATUS: Record<TurnStatus | 'new', { readonly label: string; pill: string }> = {
  new: { get label() { return t('projects.statusNew'); }, pill: '' },
  running: { get label() { return t('projects.statusRunning'); }, pill: 'run' },
  done: { get label() { return t('projects.statusDone'); }, pill: 'ok' },
  paused: { get label() { return t('projects.statusPaused'); }, pill: 'warn' },
  failed: { get label() { return t('projects.statusFailed'); }, pill: 'bad' },
  interrupted: { get label() { return t('projects.statusCutOff'); }, pill: 'warn' },
};
