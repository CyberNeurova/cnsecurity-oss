import { t } from './i18n';

export const pretty = (s: string | null | undefined) =>
  String(s ?? '').replace(/[_-]+/g, ' ').replace(/^\w/, (c) => c.toUpperCase());

export function ago(unixSecs: number): string {
  const d = Math.max(0, Date.now() / 1000 - unixSecs);
  if (d < 60) return t('projects.agoNow');
  if (d < 3600) return t('projects.agoMin', { n: Math.floor(d / 60) });
  if (d < 86400) return t('projects.agoHour', { n: Math.floor(d / 3600) });
  return t('projects.agoDay', { n: Math.floor(d / 86400) });
}

export function clock(fromMs: number, toMs = Date.now()): string {
  const s = Math.max(0, Math.round((toMs - fromMs) / 1000));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const mm = h ? String(m).padStart(2, '0') : String(m);
  return (h ? `${h}:` : '') + `${mm}:${String(s % 60).padStart(2, '0')}`;
}

export function duration(ms: number | undefined): string {
  if (!ms || ms < 1000) return '';
  if (ms < 60000) return `${Math.round(ms / 1000)}s`;
  if (ms >= 3600000) return `${Math.floor(ms / 3600000)}h ${Math.floor((ms % 3600000) / 60000)}m`;
  return `${Math.floor(ms / 60000)}m ${Math.round((ms % 60000) / 1000)}s`;
}

export const bytes = (n: number) =>
  n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`;

export const isHttp = (link: string) => /^https?:\/\//i.test(link);

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type Severity = (typeof SEVERITIES)[number];
export function severityOf(raw: unknown): Severity {
  const s = String(raw ?? '').toLowerCase();
  return (SEVERITIES as readonly string[]).includes(s) ? (s as Severity) : 'info';
}

/** An info item records a fact (a page captured, a note, a reference): it is
 * reviewed apart from findings and never counted as one. */
export const isInfo = (f: { severity?: string }) => severityOf(f.severity) === 'info';

/** A finding counts only when its proof checks out: a quote found in the
 * run's own output or captured traffic. The rest are shown as not proven. */
export const isProven = (f: { proof?: { state: string } }) => f.proof?.state === 'verified';

/** A session's target as people should read it: the project folder itself has a name. */
export function targetLabel(target: string | undefined | null): string {
  const v = (target ?? '').trim();
  if (!v || v === '.' || v === './') return t('projects.projectFiles');
  return v;
}

/** Open and counted: proven, not info, and not fixed or verified fixed. */
export const isOpenFinding = (f: { severity?: string; proof?: { state: string }; state?: string }) =>
  !isInfo(f) && isProven(f) && (!f.state || f.state === 'new' || f.state === 'open' || f.state === 'regressed');

export type Grade = 'A' | 'B' | 'C' | 'D' | 'F';

/** A grade from open findings: F with any critical, D with a high, C with a
 * medium, B with only lows, A with none (one rule, shown on hover). */
export function gradeOf(findings: { severity?: string; proof?: { state: string }; state?: string }[]): Grade {
  const open = new Set(findings.filter(isOpenFinding).map((f) => severityOf(f.severity)));
  return open.has('critical') ? 'F' : open.has('high') ? 'D' : open.has('medium') ? 'C' : open.has('low') ? 'B' : 'A';
}

/** A person's call that takes a finding out of the open count: a duplicate, a
 * false positive, an accepted risk, a fix. It stays in the list, faded. */
export const DISMISSED_STATUSES = ['false_positive', 'duplicate', 'accepted_risk', 'fixed'];
export const isDismissed = (f: { status?: string | null }): boolean => DISMISSED_STATUSES.includes(f.status ?? 'new');
