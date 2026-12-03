import { t } from '../lib/i18n';
import { Logo } from './Logo';

/** A server's page for someone not signed in. The account server asks for the password, never this page. */
export function SignIn({ signedOut }: { signedOut: boolean }) {
  return (
    <main className="signed-out">
      <div className="card">
        <Logo size={40} />
        <h1>{t(signedOut ? 'out.title' : 'in.title')}</h1>
        <p className="hint">{t(signedOut ? 'out.lede' : 'in.lede')}</p>
        <a className="btn" href={'/auth/login?next=' + encodeURIComponent('/' + window.location.hash)}>{t('acct.signIn')}</a>
      </div>
    </main>
  );
}
