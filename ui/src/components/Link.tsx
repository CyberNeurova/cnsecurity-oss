import { createContext, useContext, type ReactNode } from 'react';
import { isHttp } from '../lib/format';
import { Icon } from './Icon';

/**
 * Opens a link in the live run's browser (scope-checked by the server), when
 * there is one; `null` elsewhere. Provided by the session view while a run is
 * going.
 */
export const RunBrowser = createContext<((url: string) => void) | null>(null);

/**
 * A link from the agent or a tool: opens in a new tab of your own browser,
 * and, while a run's browser is live, can open in that browser instead.
 */
export function Link({ href, children }: { href: string; children?: ReactNode }) {
  const openInRun = useContext(RunBrowser);
  if (!isHttp(href)) return <span>{children ?? href}</span>;
  return (
    <span className="lnk">
      <a href={href} target="_blank" rel="noopener noreferrer">{children ?? href}</a>
      {openInRun && (
        <button type="button" className="lnk-run" title="Open in the run's browser" aria-label={`Open ${href} in the run's browser`}
                onClick={() => openInRun(href)}>
          <Icon name="globe" size={12} />
        </button>
      )}
    </span>
  );
}
