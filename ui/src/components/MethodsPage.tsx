import { useEffect, useMemo, useRef, useState } from 'react';
import { api, type Method, type MethodDraft, type MethodsLibrary } from '../api/client';
import { ago } from '../lib/format';
import { t } from '../lib/i18n';
import { Icon } from './Icon';
import { Markdown } from './Markdown';
import { SkeletonLines } from './Skeleton';

const idOf = (m: Method) => `${m.category}/${m.slug}`;

/** The form for a new method or an edit of one. */
function MethodForm({ start, categories, onSaved, onCancel }: {
  start: Method | null;
  categories: string[];
  onSaved: () => void;
  onCancel: () => void;
}) {
  const [title, setTitle] = useState(start?.title ?? '');
  const [category, setCategory] = useState(start?.category ?? 'security');
  const [when, setWhen] = useState(start?.when ?? '');
  const [tags, setTags] = useState((start?.tags ?? []).join(', '));
  const [body, setBody] = useState(start?.body ?? '');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const save = async () => {
    setBusy(true);
    setError('');
    const draft: MethodDraft = {
      title: title.trim(), category: category.trim() || 'solutions', when: when.trim(),
      tags: tags.split(',').map((x) => x.trim()).filter(Boolean), body,
      ...(start ? { previousCategory: start.category, previousSlug: start.slug } : {}),
    };
    try { await api.saveMethod(draft); onSaved(); } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  };

  return (
    <section className="card method-form">
      <div className="card-head"><h2>{start ? t('methods.edit') : t('methods.new')}</h2></div>
      <div className="card-body form-grid">
        <label className="field"><span>{t('methods.fTitle')}</span>
          <input value={title} onChange={(e) => setTitle(e.target.value)} placeholder={t('methods.fTitlePh')} />
        </label>
        <label className="field"><span>{t('methods.fCategory')}</span>
          <input list="method-cats" value={category} onChange={(e) => setCategory(e.target.value)} />
          <datalist id="method-cats">{categories.map((c) => <option key={c} value={c} />)}</datalist>
        </label>
        <label className="field wide"><span>{t('methods.fWhen')}</span>
          <input value={when} onChange={(e) => setWhen(e.target.value)} placeholder={t('methods.fWhenPh')} />
          <small className="hint">{t('methods.fWhenHint')}</small>
        </label>
        <label className="field wide"><span>{t('methods.fTags')}</span>
          <input value={tags} onChange={(e) => setTags(e.target.value)} placeholder={t('methods.fTagsPh')} />
        </label>
        <label className="field wide"><span>{t('methods.fBody')}</span>
          <textarea rows={10} value={body} onChange={(e) => setBody(e.target.value)} placeholder={t('methods.fBodyPh')} />
          <small className="hint">{t('methods.fBodyHint')}</small>
        </label>
        {error && <p className="bad-t wide">{error}</p>}
        <div className="wide form-actions">
          <button type="button" className="btn" disabled={busy || !title.trim() || !body.trim()} onClick={() => void save()}>{busy ? t('methods.saving') : t('methods.save')}</button>
          <button type="button" className="btn outline" onClick={onCancel}>{t('methods.cancel')}</button>
        </div>
      </div>
    </section>
  );
}

function MethodCard({ m, pending, onEdit, onChanged }: { m: Method; pending: boolean; onEdit: () => void; onChanged: () => void }) {
  const [open, setOpen] = useState(pending);
  const [sure, setSure] = useState(false);
  const [error, setError] = useState('');
  const act = (f: () => Promise<unknown>) => f().then(onChanged, (e) => setError((e as Error).message));
  return (
    <article className={'method-card' + (pending ? ' pending' : '')}>
      <button type="button" className="method-head" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
        <Icon name={open ? 'down' : 'chevron'} size={13} />
        <span className="method-title">{m.title}</span>
        <span className="method-cat">{m.category}</span>
        {m.source === 'agent' && <span className="method-src">{pending ? t('methods.byAgentPending') : t('methods.byAgent')}</span>}
        <span className="spacer" />
        <span className="hint">{ago(m.updated)}</span>
      </button>
      {m.when && <p className="method-when"><b>{t('methods.whenLabel')}</b> {m.when}</p>}
      {m.tags.length > 0 && <div className="method-tags">{m.tags.map((x) => <span key={x} className="tag">{x}</span>)}</div>}
      {open && <div className="method-body"><Markdown source={m.body} /></div>}
      {error && <p className="bad-t">{error}</p>}
      <div className="method-actions">
        {pending ? (
          <>
            <span className="hint">{t('methods.pendingHint')}</span>
            <span className="spacer" />
            <button type="button" className="btn small" onClick={() => void act(() => api.approveMethod(m.category, m.slug))}>{t('methods.approve')}</button>
            <button type="button" className="btn outline small" onClick={() => void act(() => api.discardMethod(m.category, m.slug))}>{t('methods.discard')}</button>
          </>
        ) : sure ? (
          <>
            <span className="hint">{t('methods.deleteSure')}</span>
            <span className="spacer" />
            <button type="button" className="btn small danger" onClick={() => void act(() => api.deleteMethod(m.category, m.slug))}>{t('methods.delete')}</button>
            <button type="button" className="btn outline small" onClick={() => setSure(false)}>{t('methods.cancel')}</button>
          </>
        ) : (
          <>
            <span className="spacer" />
            <button type="button" className="link-btn" onClick={onEdit}>{t('methods.editShort')}</button>
            <button type="button" className="link-btn" onClick={() => setSure(true)}>{t('methods.delete')}</button>
          </>
        )}
      </div>
    </article>
  );
}

/** Skills and methods: how the person likes work done, used by every run of theirs. */
export function MethodsPage() {
  const [lib, setLib] = useState<MethodsLibrary | null>(null);
  const [error, setError] = useState('');
  const [view, setView] = useState<'methods' | 'skills'>('methods');
  const [cat, setCat] = useState('all');
  const [find, setFind] = useState('');
  const [editing, setEditing] = useState<Method | 'new' | null>(null);
  const [openSkill, setOpenSkill] = useState<string | null>(null);
  const file = useRef<HTMLInputElement>(null);

  const load = () => api.methods().then((l) => { setLib(l); setError(''); }, (e) => setError((e as Error).message));
  useEffect(() => { void load(); }, []);

  const pending = useMemo(() => new Set(lib?.pending ?? []), [lib]);
  const words = find.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const all = lib?.methods ?? [];
  const waiting = all.filter((m) => pending.has(idOf(m)));
  const mine = all.filter((m) => !pending.has(idOf(m)));
  const shown = mine.filter((m) => (cat === 'all' || m.category === cat)
    && words.every((w) => `${m.title} ${m.when} ${m.tags.join(' ')} ${m.category} ${m.body}`.toLowerCase().includes(w)));
  const usedCats = [...new Set(mine.map((m) => m.category))].sort();
  const skills = (lib?.skills ?? []).filter((s) => words.every((w) => `${s.key} ${s.when}`.toLowerCase().includes(w)));

  const importFile = async (f: File) => {
    try {
      await api.importMethod(f.name, await f.text(), cat === 'all' ? '' : cat);
      await load();
    } catch (e) { setError((e as Error).message); }
  };

  return (
    <div className="narrow wide methods-page">
      <header className="proj-head">
        <span className="mode-ic big"><Icon name="book" size={20} /></span>
        <div>
          <h1>{t('methods.title')}</h1>
          <p className="hint">{t('methods.lede')}</p>
        </div>
      </header>
      {error && <div className="notice" style={{ marginBottom: '0.75rem' }}>{error}</div>}
      {!lib ? <SkeletonLines rows={6} label={t('methods.loading')} /> : (
        <>
          {waiting.length > 0 && (
            <section className="methods-pending">
              <h2><Icon name="agent" size={14} />{t('methods.pendingTitle', { n: waiting.length })}</h2>
              {waiting.map((m) => <MethodCard key={idOf(m)} m={m} pending onEdit={() => setEditing(m)} onChanged={() => void load()} />)}
            </section>
          )}

          <div className="methods-bar">
            <div className="filters" role="tablist">
              <button type="button" className="filter" aria-pressed={view === 'methods'} onClick={() => setView('methods')}>{t('methods.yours')} <span className="n">{mine.length}</span></button>
              <button type="button" className="filter" aria-pressed={view === 'skills'} onClick={() => setView('skills')}>{t('methods.skills')} <span className="n">{lib.skills.length}</span></button>
            </div>
            <span className="spacer" />
            <input type="search" className="act-find" value={find} onChange={(e) => setFind(e.target.value)} placeholder={t('methods.search')} aria-label={t('methods.search')} />
            {view === 'methods' && (
              <>
                <button type="button" className="btn outline small" onClick={() => file.current?.click()}><Icon name="up" size={13} />{t('methods.import')}</button>
                <input ref={file} type="file" accept=".md,.txt,text/markdown,text/plain" hidden onChange={(e) => { const f = e.target.files?.[0]; if (f) void importFile(f); e.target.value = ''; }} />
                <button type="button" className="btn small" onClick={() => setEditing('new')}><Icon name="plus" size={13} />{t('methods.new')}</button>
              </>
            )}
          </div>

          {editing && (
            <MethodForm start={editing === 'new' ? null : editing} categories={lib.categories}
                        onSaved={() => { setEditing(null); void load(); }} onCancel={() => setEditing(null)} />
          )}

          {view === 'methods' ? (
            <>
              {usedCats.length > 1 && (
                <div className="filters" style={{ margin: '0.25rem 0 0.75rem' }}>
                  <button type="button" className="filter" aria-pressed={cat === 'all'} onClick={() => setCat('all')}>{t('methods.allCats')}</button>
                  {usedCats.map((c) => (
                    <button key={c} type="button" className="filter" aria-pressed={cat === c} onClick={() => setCat(c)}>{c} <span className="n">{mine.filter((m) => m.category === c).length}</span></button>
                  ))}
                </div>
              )}
              {shown.length === 0 ? (
                <div className="card empty">
                  <strong>{mine.length ? t('methods.noneMatch') : t('methods.empty')}</strong>
                  {mine.length ? '' : t('methods.emptyHint')}
                </div>
              ) : (
                <div className="method-list">
                  {shown.map((m) => <MethodCard key={idOf(m)} m={m} pending={false} onEdit={() => setEditing(m)} onChanged={() => void load()} />)}
                </div>
              )}
            </>
          ) : (
            <>
              <p className="hint" style={{ margin: '0.25rem 0 0.75rem' }}>{t('methods.skillsLede')}</p>
              <div className="method-list">
                {skills.map((s) => (
                  <article key={s.key} className="method-card">
                    <button type="button" className="method-head" aria-expanded={openSkill === s.key} onClick={() => setOpenSkill((k) => (k === s.key ? null : s.key))}>
                      <Icon name={openSkill === s.key ? 'down' : 'chevron'} size={13} />
                      <span className="method-title mono">{s.key}</span>
                      <span className="method-cat">{t('methods.builtIn')}</span>
                    </button>
                    <p className="method-when"><b>{t('methods.whenLabel')}</b> {s.when}</p>
                    {openSkill === s.key && <div className="method-body"><Markdown source={s.body} /></div>}
                  </article>
                ))}
              </div>
            </>
          )}
        </>
      )}
    </div>
  );
}
