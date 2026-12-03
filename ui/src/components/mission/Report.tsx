import { useState } from 'react';
import { t } from '../../lib/i18n';
import { saveReport, type ReportInput } from '../../lib/printReport';
import { Icon } from '../Icon';
import { Markdown } from '../Markdown';

/** The run's report: the agents' write-up, and the branded document to download
 * (PDF through the print window, or HTML) with every proven finding and its proof. */
export function Report({ report, over, input }: { report: string | null; over: boolean; input?: () => Promise<ReportInput> }) {
  const [note, setNote] = useState('');
  const flash = (text: string) => { setNote(text); window.setTimeout(() => setNote(''), 2500); };
  const copy = async () => {
    if (!report) return;
    try { await navigator.clipboard.writeText(report); flash(t('report.copied')); } catch { flash(t('report.copyFailed')); }
  };
  const markdown = () => {
    if (!report) return;
    const href = URL.createObjectURL(new Blob([report], { type: 'text/markdown' }));
    const a = document.createElement('a');
    a.href = href;
    a.download = 'report.md';
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(href), 1000);
  };
  const [busy, setBusy] = useState(false);
  const save = async (as: 'pdf' | 'html') => {
    if (!input || busy) return;
    setBusy(true);
    try {
      if (!(await saveReport(input, as))) flash(t('report.popupBlocked'));
    } finally { setBusy(false); }
  };
  const canBrand = Boolean(input) && over;

  return (
    <section className="card report-card">
      <div className="card-head report-head">
        <h2><Icon name="doc" size={15} />{t('report.title')}</h2>
        <span className="spacer" />
        {note && <span className="hint">{note}</span>}
        {canBrand && (
          <>
            <button className="btn small" type="button" disabled={busy} onClick={() => void save('pdf')} title={t('report.pdfHint')}><Icon name={busy ? 'wait' : 'download'} size={13} spin={busy} />{busy ? t('report.reviewing') : t('report.pdf')}</button>
            <button className="btn outline small" type="button" disabled={busy} onClick={() => void save('html')}>{t('report.html')}</button>
          </>
        )}
        {report && <button className="btn outline small" type="button" onClick={markdown}>.md</button>}
        {report && <button className="btn outline small" type="button" onClick={() => void copy()}>{t('report.copy')}</button>}
      </div>
      <div className="card-body">
        {report ? <Markdown source={report} /> : (
          <div className="empty">
            <strong>{t('report.none')}</strong>
            {over ? (canBrand ? t('report.noneButFindings') : t('report.noneOver')) : t('report.noneLive')}
          </div>
        )}
      </div>
    </section>
  );
}
