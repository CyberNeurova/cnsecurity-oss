import type { ViewSpec } from '../../api/types';
import { t } from '../../lib/i18n';
import { Icon } from '../Icon';
import { useOpenView } from './context';
import { DiagramView } from './DiagramView';
import { TableView } from './TableView';

/** One view tool call, small, in the activity inspector. */
export function ViewPreview({ spec }: { spec: ViewSpec }) {
  const openView = useOpenView();
  const added = spec.mode === 'merge' || spec.mode === 'append';
  return (
    <div className="view-preview">
      <div className="view-preview-head">
        <span className="hint">
          {(() => {
            const [a, b = ''] = (added
              ? t('session2.addedTo', { title: '\u0001' })
              : t('session2.savedAs', { title: '\u0001' })).split('\u0001');
            return <>{a}<b>{spec.title || spec.id}</b>{b}</>;
          })()}
        </span>
        <span className="spacer" />
        {openView && (
          <button type="button" className="btn outline small" onClick={() => openView(spec.id)}>
            <Icon name="grid" size={14} />{t('session2.openInViews')}
          </button>
        )}
      </div>
      {spec.kind === 'diagram' ? <DiagramView spec={spec} compact /> : <TableView spec={spec} compact />}
    </div>
  );
}
