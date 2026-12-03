import type {
  AccountInput, Chain, Brief, BriefInfo, CardAnswer, DisclosedReport, DiagRecord, DiagSummary, EngineEvent, Exchange, FileBody, FileListing, Finding, Imported, ModeInfo, Profile, ProjectInfo, ProjectSession,
  Me, Slot, SlotList, AccountInfo, CompanyInfo, CompanyInput, CompanyMembers, CompanyInvite, BillingInfo, ModelKey, ModelKeyChange, PlatformAccount, ProgramDetail, ProgramList, ModelKeysList, ModelsList, NewModelKey, RunWhy, SavedAccount, Session, SessionSummary, StartSessionRequest, Started, TrafficRow, Usage, ViewInfo, NotifyChannel, NotifyChannels, NewNotifyChannel, ProjectAssets, RelatedHost, ProgramReview, SelfTest, ViewSpec, BrowserSession, UpdateInfo, LocalModels, LocalFit } from './types';
import { settings } from '../lib/settings';

/** One of the person's methods: how they like a kind of work done. */
export interface Method {
  slug: string;
  category: string;
  title: string;
  when: string;
  tags: string[];
  /** `user`, or `agent` when an agent saved it. */
  source: string;
  body: string;
  updated: number;
  ext: string;
}
export interface MethodDraft {
  category: string; title: string; when: string; tags: string[]; body: string;
  previousCategory?: string; previousSlug?: string;
}
export interface Skill { key: string; when: string; body: string }
export interface MethodsLibrary {
  methods: Method[];
  /** `category/slug` of methods an agent saved that wait for approval. */
  pending: string[];
  categories: string[];
  skills: Skill[];
}

/** A file a run changed: as it was and as it is after, kept for diffs and undo. */
export interface Patch {
  seq: number;
  run: string;
  path: string;
  tool: string;
  /** `null`: the patch created the file. */
  before: string | null;
  /** `null`: too big or not text to keep. */
  after: string | null;
  time: number;
  undone: boolean;
}

/** The helper's message for the main agent, and where it stands. */
export interface Proposal {
  id: string;
  message: string;
  urgency: 'critical' | 'useful';
  why: string;
  state: 'waiting' | 'sent' | 'declined' | 'sent_by_helper' | 'dropped';
  outcome?: string;
  /** Unix seconds when the helper decides if nobody has. */
  decide_at: number;
}

// Same-origin in every host: the engine serves this page, and Vite proxies in dev.
// A desktop build that talks to a remote engine sets VITE_ENGINE_BASE.
const BASE: string = import.meta.env.VITE_ENGINE_BASE ?? '';

const TOKEN_KEY = 'cn.token';

export const token = {
  get(): string {
    try { return localStorage.getItem(TOKEN_KEY) ?? ''; } catch { return ''; }
  },
  set(value: string) {
    try { localStorage.setItem(TOKEN_KEY, value); } catch { /* private mode */ }
  },
};

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

async function call<T>(path: string, init: RequestInit = {}, as: 'json' | 'text' | 'blob' = 'json'): Promise<T> {
  const headers = new Headers(init.headers);
  const t = token.get();
  if (t) headers.set('authorization', 'Bearer ' + t);
  if (init.body) headers.set('content-type', 'application/json');
  const response = await fetch(BASE + path, { ...init, headers });
  if (!response.ok) {
    let message = `The server answered ${response.status}.`;
    try {
      const body = await response.json();
      if (body && typeof body.error === 'string') message = body.error;
    } catch { /* not JSON */ }
    if (response.status === 401) {
      message = 'This server needs an access token.';
      window.dispatchEvent(new CustomEvent('cn:unauthorized'));
    }
    throw new ApiError(response.status, message);
  }
  // 204 No Content (a delete): nothing to read.
  if (response.status === 204) return undefined as T;
  return (as === 'json' ? response.json() : as === 'blob' ? response.blob() : response.text()) as Promise<T>;
}

/** A zip upload goes through XHR: fetch can't report upload progress. */
/** A file attached to a conversation, saved in the project's `attachments/`. */
export interface Attachment { path: string; name: string; size: number; image: boolean }

async function attachFile(project: string, file: File): Promise<Attachment> {
  const headers = new Headers({ 'content-type': file.type || 'application/octet-stream' });
  const t = token.get();
  if (t) headers.set('authorization', 'Bearer ' + t);
  const response = await fetch(`${BASE}/v1/projects/${encodeURIComponent(project)}/attachments?${new URLSearchParams({ file: file.name || 'pasted.png' })}`, { method: 'POST', body: file, headers });
  let body: { error?: unknown } | null = null;
  try { body = await response.json(); } catch { /* not JSON */ }
  if (response.ok && body) return body as unknown as Attachment;
  throw new ApiError(response.status, typeof body?.error === 'string' ? body.error : `The server answered ${response.status}.`);
}

function uploadZip(file: File, name: string, onProgress: (fraction: number) => void): Promise<Imported> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    const q = new URLSearchParams({ file: file.name });
    if (name) q.set('name', name);
    xhr.open('POST', `${BASE}/v1/imports/zip?${q}`);
    const t = token.get();
    if (t) xhr.setRequestHeader('authorization', 'Bearer ' + t);
    xhr.setRequestHeader('content-type', 'application/zip');
    xhr.upload.onprogress = (e) => { if (e.lengthComputable) onProgress(e.loaded / e.total); };
    xhr.onerror = () => reject(new ApiError(0, 'The upload failed. Check the connection and try again.'));
    xhr.onload = () => {
      let body: { error?: unknown } | null = null;
      try { body = JSON.parse(xhr.responseText); } catch { /* not JSON */ }
      if (xhr.status >= 200 && xhr.status < 300 && body) return resolve(body as unknown as Imported);
      let message = typeof body?.error === 'string' ? body.error : `The server answered ${xhr.status}.`;
      if (xhr.status === 401) { message = 'This server needs an access token.'; window.dispatchEvent(new CustomEvent('cn:unauthorized')); }
      if (xhr.status === 413 && typeof body?.error !== 'string') message = 'The zip is too large for this server.';
      reject(new ApiError(xhr.status, message));
    };
    xhr.send(file);
  });
}

const enc = encodeURIComponent;
const proj = (name: string, rest = '') => `/v1/projects/${enc(name)}${rest}`;
const post = (body: unknown): RequestInit => ({ method: 'POST', body: JSON.stringify(body) });
/** A run's request with the person's backup models, when they chose some. */
const withBackups = <T extends object>(body: T): T & { fallbacks?: string[] } => {
  const f = settings.fallbacks;
  return f === null ? body : { ...body, fallbacks: f };
};

/** Subdomains of a domain, and how each source did. */
export interface SubdomainList {
  domain: string;
  names: { name: string; resolves: boolean; sources: string[] }[];
  sources: { id: string; label: string; ok: boolean; count?: number; error?: string }[];
}

export const api = {
  health: () => call<{ status: string }>('/health'),
  modes: () => call<{ modes: ModeInfo[] }>('/v1/modes').then((r) => r.modes),
  profiles: () => call<{ profiles: Profile[] }>('/v1/profiles').then((r) => r.profiles),

  projects: () => call<{ projects: ProjectInfo[] }>('/v1/projects').then((r) => r.projects),
  allSessions: (mode?: string) =>
    call<{ sessions: ProjectSession[] }>('/v1/sessions' + (mode ? '?mode=' + enc(mode) : '')).then((r) => r.sessions),
  allFindings: () => call<{ findings: Finding[] }>('/v1/findings').then((r) => r.findings),
  createProject: (name: string, more: { brief?: Omit<Brief, 'program' | 'updated'>; program?: { platform: string; handle: string; assets?: string[] }; reuse?: boolean } = {}) =>
    call<{ project: ProjectInfo }>('/v1/projects', post({ name: name || null, ...more })).then((r) => r.project),
  brief: (project: string) => call<BriefInfo>(`/v1/projects/${enc(project)}/brief`),
  saveBrief: (project: string, b: Omit<Brief, 'program' | 'updated'>) =>
    call<BriefInfo>(`/v1/projects/${enc(project)}/brief`, { method: 'PUT', body: JSON.stringify(b) }),
  importGit: (url: string, name: string, branch: string) =>
    call<Imported>('/v1/imports/git', post({ url, name: name || null, branch: branch || null })),
  importZip: uploadZip,
  attach: attachFile,
  sessions: (project: string) =>
    call<{ sessions: SessionSummary[] }>(proj(project, '/sessions')).then((r) => r.sessions),
  startSession: (project: string, req: StartSessionRequest) => call<Started>(proj(project, '/sessions'), post(withBackups(req))),
  session: (project: string, id: string) => call<Session>(proj(project, `/sessions/${enc(id)}`)),
  updateSession: (project: string, id: string, settings: { run_mode?: string; title?: string; pinned?: boolean; archived?: boolean }) =>
    call<Session>(proj(project, `/sessions/${enc(id)}`), { method: 'PATCH', body: JSON.stringify(settings) }),
  deleteSession: (project: string, id: string) => call<void>(proj(project, `/sessions/${enc(id)}`), { method: 'DELETE' }),
  /** The session, its runs and their findings go to another project. */
  moveSession: (project: string, id: string, to: string) => call<Session>(proj(project, `/sessions/${enc(id)}/move`), post({ to })),
  renameProject: (project: string, name: string) => call<{ name: string }>(proj(project, '/rename'), post({ name })),
  deleteProject: (project: string, confirm: string) => call<void>(proj(project, '/delete'), post({ confirm })),
  /** `model`: the run's model (unset: the default). */
  resumeSession: (project: string, id: string, model?: string | null) =>
    call<Started>(proj(project, `/sessions/${enc(id)}/resume`), post(withBackups(model ? { model } : {}))),
  followUp: (project: string, id: string, request: string, model?: string | null) =>
    call<Started>(proj(project, `/sessions/${enc(id)}/turns`), post(withBackups(model ? { request, model } : { request }))),
  runNote: (project: string, run: string, text: string) =>
    call<{ notes: number }>(proj(project, `/runs/${enc(run)}/notes`), post({ text })),
  runAsk: (project: string, run: string, question: string) =>
    call<{ question: string; answer: string }>(proj(project, `/runs/${enc(run)}/ask`), post({ question })),
  selftest: () => call<SelfTest>('/v1/selftest'),
  reviewFinding: (project: string, id: string, platform: string, handle: string) =>
    call<ProgramReview>(proj(project, `/findings/${enc(id)}/review`), post({ platform, handle })),
  related: (project: string) => call<{ hosts: RelatedHost[]; program: boolean }>(proj(project, '/related')),
  addRelated: (project: string, host: string) =>
    call<BriefInfo>(proj(project, '/related'), { method: 'POST', body: JSON.stringify({ host }) }),
  assets: (project: string) => call<ProjectAssets>(proj(project, '/assets')),
  channels: () => call<NotifyChannels>('/v1/notifications'),
  addChannel: (c: NewNotifyChannel) => call<NotifyChannel>('/v1/notifications', post(c)),
  removeChannel: (id: string) => call<void>(`/v1/notifications/${enc(id)}`, { method: 'DELETE' }),
  usage: () => call<{ total: Usage; projects: { project: string; runs: number; usage: Usage }[] }>('/v1/usage'),
  projectUsage: (project: string) => call<{ total: Usage; runs: { run: string; usage: Usage }[] }>(proj(project, '/usage')),
  runEvents: (project: string, run: string) =>
    call<{ events: EngineEvent[] }>(proj(project, `/runs/${enc(run)}/events`)).then((r) => r.events),
  openInRunBrowser: (project: string, run: string, url: string) =>
    call<{ url: string }>(proj(project, `/runs/${enc(run)}/browser/open`), post({ url })),
  browserFrame: (project: string, run: string, since: number) =>
    call<{ open: boolean; url: string | null; seq: number | null; jpeg: string | null; still?: boolean; interactive?: boolean }>(
      proj(project, `/runs/${enc(run)}/browser/frame?since=${since}`)),
  /** The person's click, text, key or scroll while the agent has handed them the browser to sign in. */
  browserInput: (project: string, run: string, input: { kind: 'click'; fx: number; fy: number } | { kind: 'text'; text: string } | { kind: 'key'; key: string; shift?: boolean } | { kind: 'scroll'; dy: number } | { kind: 'back' }) =>
    call<{ url: string | null }>(proj(project, `/runs/${enc(run)}/browser/input`), post(input)),
  programs: (f: { q?: string; platform?: string; section?: string; bounty?: boolean; web3?: boolean; limit?: number; offset?: number; sort?: string; seed?: number }) => {
    const q = new URLSearchParams();
    if (f.q) q.set('q', f.q);
    if (f.platform) q.set('platform', f.platform);
    if (f.section) q.set('section', f.section);
    if (f.bounty) q.set('bounty', 'true');
    if (f.web3) q.set('web3', 'true');
    if (f.offset) q.set('offset', String(f.offset));
    if (f.sort) q.set('sort', f.sort);
    if (f.seed != null) q.set('seed', String(f.seed));
    if (f.limit) q.set('limit', String(f.limit));
    return call<ProgramList>('/v1/programs?' + q);
  },
  program: (platform: string, handle: string) => call<ProgramDetail>(`/v1/programs/${enc(platform)}/${enc(handle)}`),
  /** A program's logo, as a blob: the request needs the access token, which an <img> can't send. */
  programDisclosed: (platform: string, handle: string) =>
    call<{ supported: boolean; reports: DisclosedReport[] }>(`/v1/programs/${enc(platform)}/${enc(handle)}/disclosed`),
  programLogo: (platform: string, handle: string) => call<Blob>(`/v1/programs/${enc(platform)}/${enc(handle)}/logo`, {}, 'blob'),
  platformAccounts: () => call<{ enabled: boolean; accounts: PlatformAccount[] }>('/v1/programs/accounts'),
  addPlatformAccount: (a: { platform: string; username: string; token: string }) => call<PlatformAccount>('/v1/programs/accounts', post(a)),
  deletePlatformAccount: (id: string) => call<void>(`/v1/programs/accounts/${enc(id)}`, { method: 'DELETE' }),
  me: () => call<Me>('/v1/me'),
  localModels: () => call<LocalModels>('/v1/local-models'),
  checkLocalModel: (name: string) => call<{ name: string; size: number; fit: LocalFit; problem: string | null }>('/v1/local-models/check?name=' + enc(name)),
  startOllama: () => call<unknown>('/v1/local-models/start', post({})),
  pullLocalModel: (name: string) => call<unknown>('/v1/local-models/pull', post({ name })),
  cancelLocalModel: (name: string) => call<void>('/v1/local-models/cancel', post({ name })),
  useLocalModel: (name: string) => call<{ model_key: string; window: number }>('/v1/local-models/use', post({ name })),
  removeLocalModel: (name: string) => call<void>('/v1/local-models/remove', post({ name })),
  connectLmStudio: () => call<void>('/v1/local-models/lmstudio', { method: 'POST' }),
  update: () => call<UpdateInfo>('/v1/update'),
  checkUpdate: () => call<UpdateInfo>('/v1/update/check', { method: 'POST' }),
  installUpdate: () => call<UpdateInfo>('/v1/update/install', { method: 'POST' }),
  notice: () => call<{ maintenance: { message: string; since: number } | null }>('/v1/notice'),
  slots: () => call<SlotList>('/v1/slots'),
  account: () => call<AccountInfo>('/v1/account'),
  onboard: (type: 'individual' | 'company', company?: CompanyInput) => call<AccountInfo>('/v1/account/onboard', post({ type, company })),
  setLocale: (locale: string) => call<{ locale: string | null }>('/v1/account', { method: 'PATCH', body: JSON.stringify({ locale }) }),
  updateCompany: (c: CompanyInput) => call<{ company: CompanyInfo }>('/v1/company', { method: 'PATCH', body: JSON.stringify(c) }).then((r) => r.company),
  members: () => call<CompanyMembers>('/v1/company/members'),
  invite: (email: string, role: 'member' | 'admin') => call<{ invite: CompanyInvite; emailed: boolean; email_error: string | null }>('/v1/company/invites', post({ email, role })),
  revokeInvite: (id: string) => call<{ deleted: string }>(`/v1/company/invites/${enc(id)}`, { method: 'DELETE' }),
  removeMember: (user: string) => call<{ removed: string }>(`/v1/company/members/${enc(user)}`, { method: 'DELETE' }),
  acceptInvite: (id: string) => call<AccountInfo>(`/v1/invites/${enc(id)}/accept`, { method: 'POST' }),
  declineInvite: (id: string) => call<{ declined: string }>(`/v1/invites/${enc(id)}/decline`, { method: 'POST' }),
  buySlot: (kind: 'shared' | 'private', method: 'card' | 'crypto' = 'card') => call<{ id: string; checkout_url: string }>('/v1/billing/slots', post({ kind, method })),
  cancelSlot: (id: string) => call<{ cancelled: string }>(`/v1/billing/slots/${enc(id)}/cancel`, { method: 'POST' }),
  addSlot: (target: string, note: string) => call<{ slot: Slot }>('/v1/slots', post({ target, note: note || null })).then((r) => r.slot),
  removeSlot: (id: string) => call<{ deleted: string }>(`/v1/slots/${enc(id)}`, { method: 'DELETE' }),
  protectedSites: () => call<{ support: string; can_verify: boolean;
    approvals: { id: string; host: string; expires: number; reason: string; for: 'you' | 'this app' }[] }>('/v1/protected'),
  addApproval: (code: string) =>
    call<{ id: string; host: string; expires: number; reason: string }>('/v1/protected/approvals', post({ code })),
  billing: () => call<BillingInfo>('/v1/billing'),
  signOut: () => call<void>('/auth/logout', { method: 'POST' }),
  syncModelKey: (id: string) => call<ModelKey>(`/v1/model-keys/${enc(id)}/sync`, { method: 'POST' }),
  models: () => call<ModelsList>('/v1/models'),
  modelKeys: () => call<ModelKeysList>('/v1/model-keys'),
  addModelKey: (k: NewModelKey) => call<ModelKey>('/v1/model-keys', post(k)),
  updateModelKey: (id: string, c: ModelKeyChange) =>
    call<ModelKey>(`/v1/model-keys/${enc(id)}`, { method: 'PATCH', body: JSON.stringify(c) }),
  deleteModelKey: (id: string) => call<void>(`/v1/model-keys/${enc(id)}`, { method: 'DELETE' }),
  testModelKey: (id: string) => call<ModelKey>(`/v1/model-keys/${enc(id)}/test`, { method: 'POST' }),
  setProviderPolicy: (allowed: string[] | null) =>
    call<void>('/v1/model-keys/policy', { method: 'PUT', body: JSON.stringify({ allowed }) }),
  accounts: () => call<{ enabled: boolean; accounts: SavedAccount[] }>('/v1/accounts'),
  browserSessions: (project: string) =>
    call<{ enabled: boolean; days: number; sessions: BrowserSession[] }>(`/v1/projects/${enc(project)}/browser-sessions`),
  forgetBrowserSessions: (project: string, origin?: string) =>
    call<{ forgotten: number }>(`/v1/projects/${enc(project)}/browser-sessions` + (origin ? `?origin=${enc(origin)}` : ''), { method: 'DELETE' }),
  createAccount: (a: AccountInput) => call<SavedAccount>('/v1/accounts', post(a)),
  updateAccount: (id: string, a: AccountInput) =>
    call<SavedAccount>(`/v1/accounts/${enc(id)}`, { method: 'PATCH', body: JSON.stringify(a) }),
  deleteAccount: (id: string) => call<{ deleted: string }>(`/v1/accounts/${enc(id)}`, { method: 'DELETE' }),
  forgetSession: (id: string) => call<SavedAccount>(`/v1/accounts/${enc(id)}/forget`, { method: 'POST' }),
  diagRecords: (q: { days?: number; level?: string; area?: string; run?: string; q?: string; limit?: number }) => {
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries(q)) if (v !== undefined && v !== '') p.set(k, String(v));
    return call<{ records: DiagRecord[] }>('/v1/diag/records?' + p.toString()).then((r) => r.records);
  },
  diagSummary: (days: number) => call<DiagSummary>(`/v1/diag/summary?days=${days}`),
  runWhy: (project: string, run: string) => call<RunWhy>(proj(project, `/runs/${enc(run)}/why`)),
  traffic: (project: string, run: string) =>
    call<{ live: boolean; rows: TrafficRow[] }>(proj(project, `/runs/${enc(run)}/traffic`)),
  exchange: (project: string, run: string, n: number) =>
    call<Exchange>(proj(project, `/runs/${enc(run)}/traffic/${n}`)),
  answerCard: (project: string, run: string, card: string, body: CardAnswer) =>
    call<{ status: string }>(proj(project, `/runs/${enc(run)}/approvals/${enc(card)}`), post(body)),
  setFindingStatus: (project: string, id: string, status: string, note?: string) =>
    call<{ status: string; note: string | null }>(proj(project, `/findings/${enc(id)}`), { method: 'PATCH', body: JSON.stringify({ status, note }) }),
  exportFindings: (project: string, format: 'json' | 'csv' | 'zip', all = false) =>
    call<Blob>(proj(project, `/findings/export?format=${format}${all ? '&all=true' : ''}`), {}, 'blob'),
  findings: (project: string) => call<{ findings: Finding[] }>(proj(project, '/findings')).then((r) => r.findings),
  /** A domain's subdomains from every public source at once, whether each resolves and who found it. */
  subdomains: (domain: string) => call<SubdomainList>('/v1/subdomains?domain=' + enc(domain)),
  /** The names in the owner's zone file. */
  subdomainsZone: (domain: string, text: string) => call<SubdomainList>('/v1/subdomains/zone', post({ domain, text })),
  /** Every record name in the owner's Cloudflare zone: the token is used once and never kept. */
  subdomainsCloudflare: (domain: string, token: string) => call<SubdomainList>('/v1/subdomains/cloudflare', post({ domain, token })),
  /** A session that looks for every subdomain (wordlist, permutations, zone transfer) and records them as assets. */
  discover: (project: string, domain: string) => call<Started>(proj(project, '/discover'), post({ domain })),
  chains: (project: string) => call<{ chains: Chain[] }>(proj(project, '/chains')).then((r) => r.chains),
  report: (project: string, run?: string) =>
    call<string>(proj(project, '/report' + (run ? '?path=' + enc(run) : '')), {}, 'text'),
  views: (project: string) => call<{ views: ViewInfo[] }>(proj(project, '/views')).then((r) => r.views),
  view: (project: string, id: string) => call<ViewSpec>(proj(project, `/views/${enc(id)}`)),
  files: (project: string) => call<FileListing>(proj(project, '/files')),
  /** A question about one file, answered from the file without starting a run. */
  askFile: (project: string, q: { path: string; line: number | null; question: string; session?: string }) =>
    call<{ path: string; line: number | null; question: string; answer: string }>(proj(project, '/files/ask'), post(q)),
  methods: () => call<MethodsLibrary>('/v1/methods'),
  saveMethod: (m: MethodDraft) => call<Method>('/v1/methods', post(m)),
  importMethod: (fileName: string, text: string, category: string) => call<Method>('/v1/methods/import', post({ fileName, text, category })),
  deleteMethod: (category: string, slug: string) => call<{ deleted: boolean }>(`/v1/methods/${enc(category)}/${enc(slug)}`, { method: 'DELETE' }),
  approveMethod: (category: string, slug: string) => call<Method>(`/v1/methods/${enc(category)}/${enc(slug)}/approve`, { method: 'POST' }),
  discardMethod: (category: string, slug: string) => call<{ discarded: boolean }>(`/v1/methods/${enc(category)}/${enc(slug)}/discard`, { method: 'POST' }),
  /** Every patch the runs made in the project, newest first, and undoing one. */
  patches: (project: string) => call<{ patches: Patch[] }>(proj(project, '/patches')).then((r) => r.patches),
  undoPatch: (project: string, run: string, seq: number) => call<Patch>(proj(project, `/patches/${enc(run)}/${seq}/undo`), { method: 'POST' }),
  /** The report's cover, written from the run's record by the person's model. */
  reportBrief: (project: string, run: string) =>
    call<{ tested: string; not_tested: string; method: string; summary: string }>(proj(project, `/runs/${enc(run)}/brief`), { method: 'POST' }),
  /** A question about what a page shows, answered from that data; during a run the
   * helper may propose a message for the agent. */
  viewAsk: (project: string, q: { label: string; data: string; question: string; session?: string; run?: string; history?: Array<{ question: string; answer: string }>; propose?: boolean }) =>
    call<{ label: string; question: string; answer: string; proposal: Proposal | null }>(proj(project, '/view-ask'), post(q)),
  proposal: (project: string, id: string) => call<Proposal>(proj(project, `/view-ask/${enc(id)}`)),
  decideProposal: (project: string, id: string, send: boolean) => call<Proposal>(proj(project, `/view-ask/${enc(id)}`), post({ send })),
  file: (project: string, path: string) => call<FileBody>(proj(project, '/file?path=' + enc(path))),
  /** A file's bytes, served as an opaque download; the caller picks the type it renders. */
  fileBytes: (project: string, path: string) => call<Blob>(proj(project, '/file/raw?path=' + enc(path)), {}, 'blob'),

  cancel: (run: string) => call<{ status: string }>(`/v1/jobs/${enc(run)}/cancel`, { method: 'POST' }),
  // EventSource cannot send a header, so a token goes in the query here only.
  streamUrl: (run: string) => {
    const t = token.get();
    return `${BASE}/v1/jobs/${enc(run)}/stream` + (t ? '?token=' + enc(t) : '');
  },
};

/** Tell the server about an error in this page. Never throws; at most once per message a minute. */
const reported = new Map<string, number>();
export function reportPageError(kind: string, message: string, stack?: string) {
  const key = kind + message;
  const now = Date.now();
  if ((reported.get(key) ?? 0) > now - 60_000) return;
  reported.set(key, now);
  const headers: Record<string, string> = { 'content-type': 'application/json' };
  const t = token.get();
  if (t) headers.authorization = 'Bearer ' + t;
  try {
    void fetch(BASE + '/v1/diag/client', {
      method: 'POST', headers, keepalive: true,
      body: JSON.stringify({ kind, message: message.slice(0, 1000), stack: stack?.slice(0, 4000), url: location.href }),
    }).catch(() => {});
  } catch { /* nothing to do */ }
}
