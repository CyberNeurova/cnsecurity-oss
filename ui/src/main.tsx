import { Component, StrictMode, type ErrorInfo, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import { reportPageError } from './api/client';
import { App } from './App';
import { initI18n, t } from './lib/i18n';
import './styles.css';

// Errors in this page go to the platform log, so a failure someone saw can be found later.
window.addEventListener('error', (e) => reportPageError('error', e.message || String(e.error), e.error?.stack));
window.addEventListener('unhandledrejection', (e) => {
  const r = e.reason;
  reportPageError('rejection', r instanceof Error ? r.message : String(r), r instanceof Error ? r.stack : undefined);
});

/** A crash anywhere in the app: say so plainly, report it, and offer a reload. */
class Crash extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  componentDidCatch(error: Error, info: ErrorInfo) {
    reportPageError('crash', error.message, `${error.stack ?? ''}\n${info.componentStack ?? ''}`);
  }
  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div className="narrow" role="alert">
        <div className="card empty">
          <strong>{t('projects.crashTitle')}</strong>
          {t('projects.crashBody')}
          <button type="button" className="btn small" style={{ marginTop: '0.75rem' }} onClick={() => location.reload()}>{t('projects.reload')}</button>
        </div>
      </div>
    );
  }
}

await initI18n();

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <Crash>
      <App />
    </Crash>
  </StrictMode>,
);
