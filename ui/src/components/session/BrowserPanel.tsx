import { useEffect, useRef, useState, type FormEvent, type MouseEvent as RMouseEvent, type WheelEvent as RWheelEvent } from 'react';
import { api } from '../../api/client';
import { describeBrowserStep, hostOf } from '../../lib/browserSteps';
import type { Action } from '../../state/mission';
import { t } from '../../lib/i18n';
import { Icon } from '../Icon';

/** Whether a run's browser actions have a page or a screenshot to show. */
export function hasBrowserPage(actions: Action[]): boolean {
  return actions.some((a) => a.name === 'Browser' && (a.detail?.kind === 'site' || a.detail?.kind === 'image'));
}

/** Polling gaps: about five frames a second while the window has focus. */
const FOCUSED_MS = 200;
const BACKGROUND_MS = 1000;

interface Live { open: boolean; url: string | null; src: string | null; still: boolean; interactive: boolean }
const NONE: Live = { open: false, url: null, src: null, still: false, interactive: false };

/**
 * The run's browser, live, while `on`. Frames come from the server only when
 * newer than the last one shown, so an idle page costs one small request per
 * tick. Stops when the page is hidden, the run ends or the server says no.
 * A run that isn't going is asked once, for the last frame it showed.
 */
function useLiveBrowser(project: string, run: string | null, on: boolean): Live {
  const [live, setLive] = useState<Live>(NONE);
  const seq = useRef(0);

  useEffect(() => {
    setLive(NONE);
    seq.current = 0;
  }, [run]);

  useEffect(() => {
    if (!run) return;
    let stopped = false;
    let timer = 0;
    const tick = async () => {
      if (stopped) return;
      if (document.visibilityState === 'visible') {
        try {
          const f = await api.browserFrame(project, run, seq.current);
          if (stopped) return;
          if (f.seq !== null && f.jpeg) seq.current = f.seq;
          setLive((prev) => ({
            open: f.open,
            url: f.url ?? prev.url,
            src: f.jpeg ? `data:image/jpeg;base64,${f.jpeg}` : prev.src,
            still: Boolean(f.still) || (!f.open && prev.src !== null),
            interactive: Boolean(f.interactive),
          }));
        } catch {
          return; // The run isn't ours or is gone: no more asking.
        }
      }
      if (on) timer = window.setTimeout(tick, document.hasFocus() ? FOCUSED_MS : BACKGROUND_MS);
    };
    tick();
    return () => { stopped = true; window.clearTimeout(timer); };
  }, [project, run, on]);

  return live;
}

/** Where a click on an `object-fit: contain; object-position: top` image
 * lands on the page, as fractions of the frame; null outside the picture. */
function frameFraction(img: HTMLImageElement, e: RMouseEvent<HTMLImageElement>): { fx: number; fy: number } | null {
  const r = img.getBoundingClientRect();
  if (!img.naturalWidth || !img.naturalHeight) return null;
  const scale = Math.min(r.width / img.naturalWidth, r.height / img.naturalHeight);
  const w = img.naturalWidth * scale, h = img.naturalHeight * scale;
  const fx = (e.clientX - r.left - (r.width - w) / 2) / w;
  const fy = (e.clientY - r.top) / h;
  return fx >= 0 && fx <= 1 && fy >= 0 && fy <= 1 ? { fx, fy } : null;
}

/** The person's controls while the agent waits for them to sign in: click
 * the page, type here, press keys. Nothing typed is shown or kept. */
function SignInControls({ project, run }: { project: string; run: string }) {
  const [text, setText] = useState('');
  const [shown, setShown] = useState(false);
  const [error, setError] = useState('');
  const send = async (input: Parameters<typeof api.browserInput>[2]) => {
    setError('');
    try { await api.browserInput(project, run, input); } catch (e) { setError((e as Error).message); }
  };
  const typeThen = async (key?: string) => {
    if (text) { await send({ kind: 'text', text }); setText(''); }
    if (key) await send({ kind: 'key', key });
  };
  const submit = (e: FormEvent) => { e.preventDefault(); void typeThen('Enter'); };
  return (
    <div className="bp-hand">
      <p className="bp-hand-title"><Icon name="user" size={13} /><b>{t('session2.handTitle')}</b></p>
      <p className="hint">{t('session2.handHint')}</p>
      <form className="bp-hand-type" onSubmit={submit} autoComplete="off">
        <input value={text} onChange={(e) => setText(e.target.value)} type={shown ? 'text' : 'password'} autoComplete="off"
               spellCheck={false} placeholder={t('session2.handType')} aria-label={t('session2.handType')} />
        <button type="button" className="icon-btn sm" onClick={() => setShown((v) => !v)} title={shown ? t('session2.handHide') : t('session2.handShow')} aria-label={shown ? t('session2.handHide') : t('session2.handShow')}>
          <Icon name="eye" size={13} />
        </button>
        <button type="button" className="btn outline small" onClick={() => void typeThen()} disabled={!text}>{t('session2.handSend')}</button>
        <button type="submit" className="btn small">{t('session2.handEnter')}</button>
      </form>
      <div className="bp-hand-keys">
        <button type="button" className="btn outline small" onClick={() => void typeThen('Tab')}>Tab</button>
        <button type="button" className="btn outline small" onClick={() => void send({ kind: 'key', key: 'Backspace' })}>⌫</button>
        <button type="button" className="btn outline small" onClick={() => void send({ kind: 'back' })}><Icon name="back" size={12} />{t('session2.handBack')}</button>
      </div>
      {error && <p className="hint bad-t">{error}</p>}
    </div>
  );
}

/** Puts a node where a translated string has its placeholder. */
const NODE = '\u0001';
function withNode(text: string, node: React.ReactNode) {
  const [a, b = ''] = text.split(NODE);
  return <>{a}{node}{b}</>;
}

function Toolbar({ url, badge }: { url: string | null; badge: React.ReactNode }) {
  const [copied, setCopied] = useState(false);
  const secure = url?.startsWith('https://');
  const web = Boolean(url && /^https?:\/\//.test(url));
  const copy = async () => {
    if (!url) return;
    try { await navigator.clipboard.writeText(url); setCopied(true); window.setTimeout(() => setCopied(false), 1500); } catch { /* refused */ }
  };
  return (
    <div className="bp-urlbar" title={url ?? undefined}>
      <Icon name={secure ? 'shield' : 'globe'} size={12} />
      {url ? (
        <span className="bp-url"><b>{hostOf(url)}</b>{url.replace(/^https?:\/\/[^/]+/, '')}</span>
      ) : (
        <span className="bp-url muted">{t('session2.noPageOpen')}</span>
      )}
      {badge}
      {url && (
        <button type="button" className="bp-act" onClick={copy} aria-label={copied ? t('session2.copied') : t('session2.copyAddress')} title={copied ? t('session2.copied') : t('session2.copyAddress')}>
          <Icon name={copied ? 'ok' : 'copy'} size={12} />
        </button>
      )}
      {web && (
        <a className="bp-act" href={url!} target="_blank" rel="noopener noreferrer"
           aria-label={t('session2.openInBrowser')} title={t('session2.openInBrowserTitle')}>
          <Icon name="arrow" size={12} />
        </a>
      )}
    </div>
  );
}

/** The browser tab of the side panel: where the agent's browser is, what it shows, and what it did. */
export function BrowserPanel({ actions, project, run, running }: {
  actions: Action[];
  project: string;
  run: string | null;
  /** The run is going, so its browser can be watched live. */
  running: boolean;
}) {
  const logRef = useRef<HTMLDivElement>(null);
  // The steps are folded away by default: the page gets the room.
  const [stepsOpen, setStepsOpen] = useState(() => {
    try { return localStorage.getItem('cn.browserSteps') === 'open'; } catch { return false; }
  });
  const toggleSteps = () => setStepsOpen((v) => {
    try { localStorage.setItem('cn.browserSteps', v ? 'closed' : 'open'); } catch { /* private mode */ }
    return !v;
  });
  const browserActions = actions.filter((a) => a.name === 'Browser');
  const live = useLiveBrowser(project, run, running);

  const lastSite = [...browserActions].reverse()
    .find((a) => a.detail?.kind === 'site')?.detail as { kind: 'site'; url: string; title: string } | undefined;
  const lastImg = [...browserActions].reverse()
    .find((a) => a.detail?.kind === 'image')?.detail as { kind: 'image'; alt: string; data_url: string } | undefined;
  const url = live.url || lastSite?.url || null;
  const showingLive = running && live.open && live.src !== null;
  // The agent has handed the browser to the person to sign in.
  const handed = showingLive && live.interactive && run !== null;
  const lastWheel = useRef(0);
  const click = (e: RMouseEvent<HTMLImageElement>) => {
    if (!handed || !run) return;
    const at = frameFraction(e.currentTarget, e);
    if (at) void api.browserInput(project, run, { kind: 'click', ...at }).catch(() => {});
  };
  const wheel = (e: RWheelEvent<HTMLImageElement>) => {
    if (!handed || !run || Date.now() - lastWheel.current < 150) return;
    lastWheel.current = Date.now();
    void api.browserInput(project, run, { kind: 'scroll', dy: Math.max(-800, Math.min(800, e.deltaY * 2)) }).catch(() => {});
  };
  // When the run's browser is gone: the page as it last looked, else the last screenshot.
  const lastView = !showingLive && live.still ? live.src : null;
  const shot = showingLive ? live.src : lastView ?? lastImg?.data_url ?? null;

  useEffect(() => {
    const el = logRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [browserActions.length, stepsOpen]);
  const lastStep = browserActions[browserActions.length - 1];
  // The account the browser last signed in with, this run.
  const signedIn = [...browserActions].reverse().map((a) => a.detail?.kind === 'listing' && a.detail.target.startsWith('Signed in as ')
    ? a.detail.target.slice('Signed in as '.length) : null).find(Boolean) ?? null;

  return (
    <div className="browser-panel">
      <Toolbar url={url} badge={showingLive ? (
        <span className="bp-live" title={t('session2.liveTitle')}><i />{t('session2.live')}</span>
      ) : lastView ? (
        <span className="bp-still" title={t('session2.lastViewTitle')}>{t('session2.lastView')}</span>
      ) : shot ? (
        <span className="bp-still" title={t('session2.lastShotTitle')}>{t('session2.screenshot')}</span>
      ) : null} />
      {signedIn && (
        <div className="bp-signed" title={t('session2.signedInTitle')}>
          <Icon name="user" size={12} />{withNode(t('session2.signedInAs', { account: NODE }), <b className="mono">{signedIn}</b>)}
        </div>
      )}

      {handed && run && <SignInControls project={project} run={run} />}
      <div className={'bp-viewport' + (handed ? ' handed' : '')}>
        {shot ? (
          <img className="bp-shot" src={shot} alt={showingLive ? t('session2.altLive') : lastView ? t('session2.altLast') : lastImg?.alt || t('session2.altPage')}
               onClick={click} onWheel={wheel} />
        ) : (
          <div className="bp-no-shot">
            <Icon name="globe" size={24} />
            <span>
              {running && live.open ? t('session2.connecting')
                : running ? t('session2.opensWhenUsed')
                : lastSite ? t('session2.noShot')
                : t('session2.nothingToShow')}
            </span>
          </div>
        )}
        {lastSite?.title && !showingLive && (
          <div className="bp-page-meta"><Icon name="doc" size={11} /><span>{lastSite.title}</span></div>
        )}
      </div>

      <button type="button" className="bp-steps-bar" aria-expanded={stepsOpen} onClick={toggleSteps}
              title={stepsOpen ? t('session2.hideSteps') : t('session2.showSteps')}>
        <Icon name={stepsOpen ? 'down' : 'up'} size={13} />
        <span className="k">{t('session2.steps')}</span>
        {browserActions.length > 0 && <span className="count">{browserActions.length}</span>}
        {!stepsOpen && lastStep && <span className="last">{describeBrowserStep(lastStep)}</span>}
      </button>
      {stepsOpen && (
        <div className="bp-log" ref={logRef}>
          {browserActions.length === 0 && <p className="bp-empty">{t('session2.noBrowserUse')}</p>}
          {browserActions.map((a) => (
            <div key={a.id} className={`bp-entry ${a.state}`}>
              <Icon name={a.state === 'bad' ? 'bad' : a.state === 'run' ? 'wait' : a.detail?.kind === 'site' ? 'globe' : 'activity'} size={12} spin={a.state === 'run'} />
              <div className="bp-entry-body">
                <span className="bp-entry-label">{describeBrowserStep(a)}</span>
                {a.detail?.kind === 'site' && <span className="bp-entry-host">{hostOf(a.detail.url)}</span>}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
