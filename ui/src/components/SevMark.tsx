import { rem } from '../lib/scale';
import { severityOf } from '../lib/format';

/** A finding's severity at a glance: a filled mark for critical and high,
 * signal bars for the rest (as many lit bars as it is severe). */
export function SevMark({ severity, size = 14 }: { severity?: string; size?: number }) {
  const s = severityOf(severity);
  if (s === 'critical' || s === 'high') {
    return (
      <svg className={'sev-mark ' + s} width={size} height={size} style={{ width: rem(size), height: rem(size) }} viewBox="0 0 16 16" aria-hidden="true">
        <rect x="1" y="1" width="14" height="14" rx="3" fill="currentColor" />
        <path d="M8 4.2v4.6M8 11.2v.4" stroke="var(--bg)" strokeWidth="2" strokeLinecap="round" />
      </svg>
    );
  }
  const lit = s === 'medium' ? 3 : s === 'low' ? 2 : 1;
  return (
    <svg className={'sev-mark ' + s} width={size} height={size} style={{ width: rem(size), height: rem(size) }} viewBox="0 0 16 16" aria-hidden="true">
      {[0, 1, 2, 3].map((i) => (
        <rect key={i} x={1 + i * 4} y={12 - i * 3} width="2.6" height={3 + i * 3} rx=".6"
              fill="currentColor" opacity={i < lit ? 1 : 0.25} />
      ))}
    </svg>
  );
}
