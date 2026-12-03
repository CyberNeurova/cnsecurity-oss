import { rem } from '../lib/scale';
/** The CyberNeurova mark (the same one as chat.cyberneurova.ai and the research site). */
export function Logo({ size = 20 }: { size?: number }) {
  return (
    <svg className="cn-logo" width={size} height={size} style={{ width: rem(size), height: rem(size) }} viewBox="0 0 512 512" aria-hidden="true">
      <rect width="512" height="512" rx="96" fill="#0B1221" />
      <g fill="none" stroke="#2FE0C7" strokeWidth="26" strokeLinecap="round" strokeLinejoin="round">
        <path d="M165 232 L96 168" />
        <path d="M158 285 L82 290" />
        <path d="M168 322 L100 380" />
        <path d="M276 258 Q346 244 368 200 Q380 174 376 156" />
        <line x1="374" y1="154" x2="420" y2="124" />
      </g>
      <g fill="#2FE0C7">
        <circle cx="220" cy="270" r="58" />
        <circle cx="374" cy="154" r="22" />
        <circle cx="422" cy="122" r="15" />
      </g>
    </svg>
  );
}
