import { useEffect, useRef, useState, type ClipboardEvent, type DragEvent, type FormEvent } from 'react';
import { uiScale } from '../../lib/scale';
import { t } from '../../lib/i18n';
import { settings } from '../../lib/settings';
import { enterKey } from '../../lib/keys';
import { Icon } from '../Icon';
import { ModelSelect } from '../ModelSelect';
import { Picker } from '../Picker';
import { RUN_MODES } from '../../lib/modes';
import type { RunModeId } from '../../api/types';

export interface RailContext { path: string; line: number | null }

/** A file being attached to the next message: uploading, ready, or failed. */
export interface Attaching { id: number; name: string; image: boolean; path?: string; error?: string }

/** While a run works: a note it takes in, or a question answered beside it. */
export type Talk = 'note' | 'ask';

/** The session's message box: always under the tabs, like a chat's. */
export function RunComposer({ draft, onDraft, context, onClearContext, about = null, onClearAbout, onSend, talk, onTalk, sending, error, running, stopping, onStop,
  attachments = [], onAttachFiles, onRemoveAttachment, onOpenAttachment, section = null, onAttachSection, onRemoveSection,
  runMode, onRunMode, model = null, onModel }: {
  draft: string;
  onDraft: (text: string) => void;
  context: RailContext | null;
  onClearContext: () => void;
  /** What the page shows, when a question here is answered from it. */
  about?: string | null;
  onClearAbout?: () => void;
  onSend: () => void;
  talk: Talk;
  onTalk: (t: Talk) => void;
  sending: boolean;
  error: string;
  running: boolean;
  stopping: boolean;
  onStop: () => void;
  /** Files going with the next message (`attachments/` in the project). */
  attachments?: Attaching[];
  onAttachFiles?: (files: File[]) => void;
  onRemoveAttachment?: (id: number) => void;
  /** Open an attached file to look at it. */
  onOpenAttachment?: (path: string) => void;
  /** A section of the page going with the next message, by its label. */
  section?: string | null;
  /** Attach what the page shows (the "About" section) to the message instead of asking about it. */
  onAttachSection?: () => void;
  onRemoveSection?: () => void;
  /** What waits for a person in this session's runs. */
  runMode?: RunModeId;
  onRunMode?: (m: RunModeId) => void;
  /** The model the next message or resume runs on (null: the default). */
  model?: string | null;
  onModel?: (m: string | null) => void;
}) {
  const picker = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);
  const uploading = attachments.some((a) => !a.path && !a.error);
  const take = (list: FileList | null | undefined) => {
    const files = [...(list ?? [])];
    if (files.length && onAttachFiles) onAttachFiles(files);
  };
  const onPaste = (e: ClipboardEvent<HTMLTextAreaElement>) => {
    if (!onAttachFiles || !e.clipboardData.files.length) return;
    e.preventDefault();
    take(e.clipboardData.files);
  };
  const onDrop = (e: DragEvent<HTMLDivElement>) => {
    if (!onAttachFiles) return;
    e.preventDefault();
    setDragging(false);
    take(e.dataTransfer.files);
  };
  const input = useRef<HTMLTextAreaElement>(null);
  useEffect(() => { if (draft) input.current?.focus(); }, [draft, context]);
  // Grow with the text, up to a limit.
  useEffect(() => {
    const el = input.current;
    if (!el) return;
    el.style.height = 'auto';
    el.style.height = `${Math.min(el.scrollHeight, 180 * uiScale())}px`;
  }, [draft]);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (draft.trim() && !sending && !uploading) onSend();
  };
  const enterSends = settings.sendWith === 'enter';
  const empty = !draft.trim();

  return (
    <form className="run-compose" onSubmit={submit}>
      <div className={'rc-box' + (dragging ? ' dragging' : '')}
           onDragOver={onAttachFiles ? (e) => { if (e.dataTransfer.types.includes('Files')) { e.preventDefault(); setDragging(true); } } : undefined}
           onDragLeave={() => setDragging(false)} onDrop={onDrop}>
        {(attachments.length > 0 || section) && (
          <div className="rc-attached" aria-label={t('session.attachedFiles')}>
            {section && (
              <span className="rc-chip">
                <Icon name="grid" size={12} /><span className="nm">{t('session.sectionChip', { label: section })}</span>
                <button type="button" className="link-btn" aria-label={t('session.removeAttachment')} onClick={onRemoveSection}><Icon name="close" size={12} /></button>
              </span>
            )}
            {attachments.map((a) => (
              <span key={a.id} className={'rc-chip' + (a.error ? ' bad' : '')} title={a.error ?? a.path ?? a.name}>
                <Icon name={a.error ? 'bad' : !a.path ? 'wait' : a.image ? 'image' : 'file'} size={12} spin={!a.path && !a.error} />
                {a.path && onOpenAttachment
                  ? <button type="button" className="nm rc-open" title={t('session.openAttachment', { path: a.path })} onClick={() => onOpenAttachment(a.path as string)}>{a.name}</button>
                  : <span className="nm">{a.name}</span>}
                <button type="button" className="link-btn" aria-label={t('session.removeAttachment')} onClick={() => onRemoveAttachment?.(a.id)}><Icon name="close" size={12} /></button>
              </span>
            ))}
          </div>
        )}
        {context && (
          <div className="r-context">
            <Icon name="code" size={12} /><span>{context.path}{context.line ? ` · ${t('session.lineN', { n: context.line })}` : ''}</span>
            <button type="button" className="link-btn" aria-label={t('session.removeFileContext')} onClick={onClearContext}><Icon name="close" size={12} /></button>
          </div>
        )}
        {about && (
          <div className="r-context r-about" title={t('helper.aboutHint')}>
            <Icon name="info" size={12} /><span>{t('helper.about', { label: about })}</span>
            {onAttachSection && (
              <button type="button" className="link-btn" title={t('session.attachSectionHint')} onClick={onAttachSection}>
                <Icon name="attach" size={12} />{t('session.attachSection')}
              </button>
            )}
            <button type="button" className="link-btn" aria-label={t('helper.notAbout')} onClick={onClearAbout}><Icon name="close" size={12} /></button>
          </div>
        )}
        <textarea ref={input} rows={1} value={draft} onChange={(e) => onDraft(e.target.value)} aria-label={t('session.messageAgent')}
                  placeholder={context ? t('session.placeholderFile')
                    : about ? t('helper.placeholder')
                    : running && talk === 'ask' ? t('session.placeholderAsk')
                    : running ? t('session.placeholderNote')
                    : t('session.placeholderIdle')}
                  onKeyDown={(e) => enterKey(e, () => submit(e), onDraft)} onPaste={onPaste} />
        <div className="rc-foot">
          {onAttachFiles && (
            <>
              <button type="button" className="icon-btn rc-attach" aria-label={t('session.attach')} title={t('session.attachHint')} onClick={() => picker.current?.click()}>
                <Icon name="attach" size={15} />
              </button>
              <input ref={picker} type="file" multiple hidden onChange={(e) => { take(e.target.files); e.target.value = ''; }} />
            </>
          )}
          {running && !about && (
            <div className="rc-talk" role="radiogroup" aria-label={t('session.messageKind')}>
              <button type="button" role="radio" aria-checked={talk === 'note'} className={talk === 'note' ? 'on' : ''} onClick={() => onTalk('note')}
                      title={t('session.noteTitle')}>{t('session.note')}</button>
              <button type="button" role="radio" aria-checked={talk === 'ask'} className={talk === 'ask' ? 'on' : ''} onClick={() => onTalk('ask')}
                      title={t('session.askTitle')}>{t('session.chat')}</button>
            </div>
          )}
          {runMode && onRunMode && (
            <span className="rc-pick" title={running ? t('session.appliesNow') : RUN_MODES.find((m) => m.id === runMode)?.hint}>
              <Picker name={t('session.approvals')} icon="shield" value={runMode} onChange={onRunMode}
                      options={RUN_MODES.map((m) => ({ value: m.id, label: m.label, hint: m.hint }))} />
            </span>
          )}
          {onModel && (
            <ModelSelect compact value={model} onChange={(v) => onModel(v)} title={running ? t('rc.modelNext') : undefined} />
          )}
          {error ? <span className="hint bad-t">{error}</span> : <span className="hint rc-keys">{enterSends ? t('session.hintEnter') : t('session.hintCmdEnter')}</span>}
          <span className="spacer" />
          {running && empty ? (
            <button type="button" className="send stop" disabled={stopping} onClick={onStop}
                    aria-label={stopping ? t('session.stopping') : t('session.stopRun')} title={stopping ? t('session.stoppingDots') : t('session.stopRun')}>
              <Icon name="pause" size={14} />
            </button>
          ) : (
            <button type="submit" className={'send' + (!running && !about ? ' send-start' : '')} disabled={sending || empty || uploading}
                    aria-label={about ? t('session.ask') : running ? (talk === 'ask' ? t('session.ask') : t('session.sendNote')) : t('session.startRun')} title={running ? (talk === 'ask' ? t('session.askAboutRun') : t('session.sendNoteToRun')) : !about ? t('session.startRunTitle') : t('session.send')}>
              <Icon name={sending ? 'wait' : 'send'} size={15} spin={sending} />
              {!running && !about && <span>{t('session.startRun')}</span>}
            </button>
          )}
        </div>
      </div>
    </form>
  );
}
