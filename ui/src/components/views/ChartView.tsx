import type { ChartSpec } from '../../api/types';
import { locale, t } from '../../lib/i18n';

/** The `Chart` tool's spec: bars for bar and pie, a line for line and area. */
export function ChartView({ spec }: { spec: ChartSpec }) {
  const data = spec.data ?? [];
  const max = Math.max(1e-9, ...data.map((d) => Math.abs(d.value)));
  const total = data.reduce((t, d) => t + Math.max(0, d.value), 0) || 1;
  const fmt = (v: number) => (Number.isInteger(v) ? v.toLocaleString(locale()) : v.toFixed(2));

  if (spec.kind === 'line' || spec.kind === 'area') {
    const w = 560, h = 200, pad = 28;
    const min = Math.min(0, ...data.map((d) => d.value));
    const span = Math.max(1e-9, Math.max(...data.map((d) => d.value)) - min);
    const pts = data.map((d, i) => [
      pad + (data.length > 1 ? (i * (w - pad * 2)) / (data.length - 1) : (w - pad * 2) / 2),
      h - pad - ((d.value - min) / span) * (h - pad * 2),
    ]);
    const line = pts.map(([x, y]) => `${x},${y}`).join(' ');
    return (
      <figure className="vchart">
        {spec.title && <figcaption>{spec.title}</figcaption>}
        <svg viewBox={`0 0 ${w} ${h}`} role="img" aria-label={spec.title ?? t('session2.chart')}>
          <line className="axis" x1={pad} y1={h - pad} x2={w - pad} y2={h - pad} />
          {spec.kind === 'area' && pts.length > 1 && (
            <polygon className="area" points={`${pts[0][0]},${h - pad} ${line} ${pts[pts.length - 1][0]},${h - pad}`} />
          )}
          <polyline className="line" points={line} />
          {pts.map(([x, y], i) => (
            <g key={i}>
              <circle cx={x} cy={y} r={3} />
              <title>{`${data[i].label}: ${fmt(data[i].value)}`}</title>
              {data.length <= 12 && <text x={x} y={h - pad + 15} textAnchor="middle">{data[i].label.slice(0, 10)}</text>}
            </g>
          ))}
        </svg>
      </figure>
    );
  }
  return (
    <figure className="vchart">
      {spec.title && <figcaption>{spec.title}</figcaption>}
      <div className="sevbars">
        {data.map((d, i) => (
          <div key={i} className="sevbar vbar">
            <span title={d.label}>{d.label}</span>
            <div className="bar"><i style={{ width: `${(Math.abs(d.value) / max) * 100}%` }} /></div>
            <b>{spec.kind === 'pie' ? `${Math.round((Math.max(0, d.value) / total) * 100)}%` : fmt(d.value)}</b>
          </div>
        ))}
      </div>
    </figure>
  );
}
