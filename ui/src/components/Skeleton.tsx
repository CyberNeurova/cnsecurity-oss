import { t } from '../lib/i18n';

// Placeholders shaped like what is loading, so the page doesn't jump when it arrives.

const WIDTHS = [92, 78, 85, 64, 88, 72, 81, 58, 90, 69];

/** `rows` lines of text-shaped placeholder. */
export function SkeletonLines({ rows = 4, label = t('projects.loading') }: { rows?: number; label?: string }) {
  return (
    <div className="sk-lines" role="status" aria-label={label}>
      {Array.from({ length: rows }, (_, i) => (
        <span key={i} className="sk" style={{ width: `${WIDTHS[i % WIDTHS.length]}%` }} />
      ))}
    </div>
  );
}

/** A file list's shape: an icon and a name per row. */
export function SkeletonList({ rows = 8, label = t('projects.loading') }: { rows?: number; label?: string }) {
  return (
    <div className="sk-list" role="status" aria-label={label}>
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="sk-row">
          <span className="sk sk-icon" />
          <span className="sk" style={{ width: `${40 + ((i * 17) % 45)}%` }} />
        </div>
      ))}
    </div>
  );
}

/** A conversation's shape: a request, some words, a step, more words. */
export function SkeletonThread({ label = t('projects.loading') }: { label?: string }) {
  return (
    <div className="sk-thread" role="status" aria-label={label}>
      <span className="sk sk-bubble" />
      <SkeletonLines rows={3} label={label} />
      <span className="sk sk-step" />
      <SkeletonLines rows={2} label={label} />
    </div>
  );
}
