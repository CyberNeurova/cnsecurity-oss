// Shapes the engine host sends. Keep in step with `ScanEvent`, `WebDetail`
// and the response structs in crates/cn_web/src/lib.rs.

/** `security` is what people choose; a session keeps the method the target picked (offensive or defensive). */
export type ModeId = 'security' | 'offensive' | 'defensive' | 'research';

export type Detail =
  | { kind: 'diff'; path: string; old: string; new: string }
  | { kind: 'file'; path: string; content: string }
  | { kind: 'output'; command: string; exit_code: number | null; stdout: string; stderr: string }
  | { kind: 'site'; url: string; title: string }
  | { kind: 'image'; alt: string; data_url: string }
  | { kind: 'listing'; target: string; content: string }
  | { kind: 'error'; message: string }
  | { kind: 'data'; content: string }
  | { kind: 'chart'; spec: ChartSpec }
  | { kind: 'view'; spec: ViewSpec };

export interface ChartSpec {
  kind: 'bar' | 'line' | 'pie' | 'area';
  title?: string | null;
  x_label?: string | null;
  y_label?: string | null;
  data: Array<{ label: string; value: number }>;
}

/** What a view item stands for, so it can be opened. */
export interface ViewRef { file?: string; line?: number; url?: string; finding?: string; exchange?: string }

export interface DiagramNode {
  id: string; label: string; kind?: string; group?: string; note?: string; status?: string; size?: number; ref?: ViewRef;
}
export interface DiagramEdge { from: string; to: string; label?: string; style?: 'solid' | 'dashed' | 'flow'; value?: number }
export interface DiagramGroup { id: string; label: string; parent?: string }
export type DiagramLayout = 'layered' | 'tree' | 'radial' | 'grid' | 'bubble';

export interface DiagramSpec {
  id: string; kind: 'diagram'; title?: string | null; layout: DiagramLayout; mode: string;
  nodes: DiagramNode[]; edges: DiagramEdge[]; groups: DiagramGroup[]; updated?: number;
}

export type ColumnType = 'text' | 'number' | 'status' | 'severity' | 'link' | 'code';
export interface TableSpec {
  id: string; kind: 'table'; title?: string | null; mode: string;
  columns: Array<{ key: string; label: string; type: ColumnType }>;
  rows: Array<Record<string, unknown> & { ref?: ViewRef }>;
  updated?: number;
}

export type ViewSpec = DiagramSpec | TableSpec;

export interface ViewInfo {
  id: string; kind: 'diagram' | 'table'; title: string | null; layout: string | null; items: number; updated: number;
}

export type EngineEvent =
  | { type: 'phase'; name: string }
  | { type: 'title'; title: string }
  | { type: 'goal'; id: string; title: string; index: number; total: number; phase?: string }
  | { type: 'task_started'; id: string; title: string }
  | { type: 'task_finished'; id: string; ok: boolean }
  | { type: 'diagnosis'; id: string; cause: string; action: string }
  | { type: 'iteration'; n: number }
  | { type: 'delta'; text: string }
  | { type: 'reply'; preview: string }
  | { type: 'tool_started'; name: string; target: string | null; label: string | null }
  | { type: 'tool_result'; name: string; ok: boolean; added: number; removed: number; detail?: Detail }
  | { type: 'tool_progress'; name: string; elapsed_ms: number; output: string | null }
  | { type: 'sub_agent'; index: number; label: string; phase: string; note: string | null }
  | { type: 'approval'; id: string; kind: 'approval' | 'question'; tool: string; summary: string; options: string[] }
  | { type: 'answered'; id: string; outcome: AskOutcome; answer?: string }
  | { type: 'notice'; message: string }
  | { type: 'user_note'; text: string }
  | { type: 'aside'; question: string; answer: string; noted?: boolean }
  | { type: 'usage'; context_tokens: number; window?: number }
  | { type: 'answer'; text: string }
  | { type: 'done'; reply: string }
  | { type: 'error'; message: string };

/** What waits for a person in a session's runs. The web never offers bypass. */
export type RunModeId = 'autonomous' | 'critical-edits' | 'auto' | 'ask' | 'manual-edit' | 'plan';

/** How an approval card or question ended. */
export type AskOutcome = 'allow' | 'allow_always' | 'deny' | 'answered' | 'timeout' | 'stopped';

/** The page's answer to a card: a decision for an approval, text for a question. */
export type CardAnswer = { decision: 'allow' | 'allow_always' | 'deny' } | { answer: string };

export interface ModeInfo {
  id: ModeId;
  title: string;
  summary: string;
}

export interface Profile {
  name: string;
  display_name: string;
  domains: string[];
}

export type FindingState = 'new' | 'open' | 'fixed' | 'verified' | 'regressed';

export interface Finding {
  id?: string;
  title?: string;
  severity?: string;
  category?: string;
  target?: string;
  description?: string;
  /** Proof-of-concept: the exact payload/request/command that reproduces the issue. */
  poc?: string;
  /** Observed output or response proving the finding. */
  evidence?: string;
  /** How this finding affects the business or its customers. */
  business_impact?: string;
  remediation?: string;
  /** CVSS 3.1 base vector, and the score that set the severity. */
  cvss?: string;
  cvss_score?: number;
  state?: FindingState;
  run_found?: string;
  run_fixed?: string;
  /** Set on lists that span projects. */
  project?: string;
  /** The scan (session) it came from, on lists that span projects. */
  session?: string;
  scan?: string;
  /** The run that recorded it. */
  run?: string;
  /** The captured request whose response proves it, and text quoted from it. */
  proof_request?: number;
  proof_quote?: string;
  /** The server's check of that quote against the captured response. */
  proof?: { state: 'verified' | 'not_found' | 'no_request' | 'no_traffic' | 'unbound'; reason: string };
  /** A person's call: new, confirmed, false_positive, duplicate, fixed, accepted_risk. */
  status?: string;
  status_note?: string | null;
  /** When the call was made (unix seconds), and who made it on a shared server. */
  status_at?: number;
  status_by?: string | null;
  /** An earlier finding this one repeats. */
  duplicate_of?: string;
  /** For code: how it flows, source → steps → sink. */
  path?: PathStep[];
}

/** Findings that together make one larger attack (the run's ChainsWrite). */
export interface Chain {
  id: string;
  ts: string;
  title: string;
  severity: string;
  /** 0–100: how sure the agent is the steps connect. */
  confidence: number;
  story: string;
  impact?: string;
  run?: string;
  /** In attack order; each joined with its finding when it still exists. */
  steps: ChainStep[];
}

export interface ChainStep {
  finding: string;
  note?: string;
  title?: string;
  severity?: string;
  category?: string;
  target?: string;
  path?: PathStep[];
  status?: string;
}

/** One place on a finding's path through the code. */
export interface PathStep {
  role: 'source' | 'step' | 'sink' | string;
  file: string;
  line: number;
  label?: string;
}

export interface FileEntry {
  path: string;
  dir: boolean;
  size: number;
}

export interface FileListing {
  entries: FileEntry[];
  truncated: boolean;
}

export interface FileBody {
  path: string;
  size: number;
  truncated: boolean;
  binary: boolean;
  content: string;
  head_hex?: string;
}

export interface ProjectInfo {
  name: string;
  sessions: number;
  updated: number;
  /** How many targets its brief lists. */
  targets?: number;
  /** The bug bounty program it was started from. */
  program?: string | null;
}

/** What may be tested in a project, what must not, and how to work. */
export interface Brief {
  targets: string[];
  out_of_scope: string[];
  instructions: string;
  program?: { platform: string; handle: string; name: string; url: string } | null;
  /** How deep runs may test (absent: evidence-led). */
  depth?: 'passive' | 'evidence' | 'full' | null;
  updated?: number;
}

export interface BriefInfo {
  brief: Brief;
  /** Where a session starts, and the scope it gets (headed sections). */
  target: string | null;
  scope: string;
}

export interface Imported {
  project: ProjectInfo;
  files: number;
  bytes: number;
}

export type TurnStatus = 'running' | 'done' | 'paused' | 'failed' | 'interrupted';

export interface Turn {
  run: string;
  request: string;
  created: number;
  status: TurnStatus;
}

export interface Session {
  id: string;
  title: string;
  mode: ModeId | '';
  profile: string;
  /** Empty in sessions saved before run modes: those run as auto. */
  run_mode?: RunModeId | '';
  target: string;
  scope: string;
  created: number;
  updated: number;
  turns: Turn[];
}

export interface SessionSummary {
  id: string;
  title: string;
  mode: ModeId | '';
  target: string;
  updated: number;
  status: TurnStatus | 'new';
  turns: number;
  run: string | null;
  pinned?: boolean;
  archived?: boolean;
  /** Cards of the latest run waiting for a person now. */
  waiting?: number;
  /** While its run is going: what it's doing and how busy it is. */
  busy?: { doing: string | null; steps: number; per_minute: number; last: number };
}

export interface ProjectSession extends SessionSummary {
  project: string;
}

export interface StartSessionRequest {
  request: string;
  target: string;
  scope: string;
  mode: ModeId | null;
  profile: string | null;
  run_mode: RunModeId;
  model: string | null;
  time_limit_secs: number | null;
}

export interface Started {
  session: Session;
  run: string;
}

/** One request a run's browser made, as a traffic table row. */
export interface TrafficRow {
  n: number;
  method: string;
  url: string;
  status: number | null;
  statusText: string;
  kind: string;
  mime: string;
  size: number | null;
  ms: number | null;
  failed: string | null;
  started: string;
  /** Set when the agent sent request `replayOf` again with changes. */
  replayOf: number | null;
  hasBody: boolean;
}

export interface Header { name: string; value: string }

/** One request in full: both sides, with the kept bodies. */
export interface Exchange extends TrafficRow {
  requestHeaders: Header[];
  responseHeaders: Header[];
  requestBody: string | null;
  responseBody: string | null;
  remote: string | null;
  /** What the replay changed: method, url, headers (null removes), body. */
  edits: { method?: string; url?: string; headers?: Record<string, string | null>; body?: string | null } | null;
}

export type DiagLevel = 'info' | 'warn' | 'error';

/** One thing that happened, from the platform log. */
export interface DiagRecord {
  ts: number;
  level: DiagLevel;
  area: string;
  event: string;
  msg?: string;
  run?: string;
  session?: string;
  project?: string;
  ms?: number;
  data?: Record<string, unknown>;
}

export interface DiagSummary {
  runs: { ended: number; outcomes: Record<string, number>; success_rate: number | null; median_ms: number | null };
  model: { calls: number; errors: number; slow_or_retried: number; median_ms: number | null; p95_ms: number | null };
  tools: { calls: number; failures: Array<{ tool: string; count: number }> };
  refusals: Record<string, number>;
  api_errors: number;
  page_errors: number;
  panics: number;
  problems: DiagRecord[];
}

export interface RunWhy { outcome: string; reasons: string[]; problems: DiagRecord[] }

/** A saved login as the page sees it: never a password or a code secret. */
export interface SavedAccount {
  id: string;
  name: string;
  site: string;
  login_url: string;
  username: string;
  has_password: boolean;
  has_otp: boolean;
  notes: string;
  created: number;
  updated: number;
  last_used: number | null;
  session: { origin: string; cookies: number; saved: number | null } | null;
  status: { signed_in: boolean; how: string; at: number } | null;
}

export interface AccountInput {
  name?: string;
  login_url?: string;
  username?: string;
  /** Write-only. On an edit, empty keeps the saved one. */
  password?: string;
  /** Write-only. "" removes it. */
  otp_secret?: string;
  notes?: string;
}

/** A model provider the server knows (Settings → Models & keys). */
export interface ProviderInfo {
  id: string;
  name: string;
  keys_url: string;
  base_url: string;
  needs_base_url: boolean;
  /** Which group of the menu it belongs to. */
  kind: 'cyber_neurova' | 'cloud' | 'own_address' | 'custom' | 'local';
  /** Works without a key. */
  keyless: boolean;
  anthropic_style: boolean;
}

export interface CachedModel {
  /** The person typed this name. */
  named?: boolean;
  /** What a run is started with: `provider:model`. */
  key: string;
  id: string;
  name: string | null;
  context_tokens: number;
  max_output_tokens: number;
  vision: boolean | null;
}

/** A saved provider key, as the page sees it: never the key itself. */
export interface ModelKey {
  id: string;
  provider: string;
  provider_name: string;
  label: string;
  owner: 'user' | 'company';
  /** The key's last four characters (empty for a short key). */
  last4: string;
  base_url: string | null;
  check: { ok: boolean; at: number; message: string | null } | null;
  models: CachedModel[];
  created: number;
  updated: number;
  last_used: number | null;
  /** Local app: when it was last saved to the person's CyberNeurova account. */
  synced_at: number | null;
  can_manage: boolean;
}

export interface ModelKeysList {
  enabled: boolean;
  local: boolean;
  providers: ProviderInfo[];
  keys: ModelKey[];
  company?: { id: string; admin: boolean } | null;
  /** Providers the company allows; null = any. */
  policy?: string[] | null;
}

export interface NewModelKey {
  provider: string;
  label?: string;
  api_key: string;
  base_url?: string;
  /** Model names, for an address that doesn't list them. */
  models?: string[];
  company?: boolean;
}

export interface ModelKeyChange {
  models?: string[];
  label?: string;
  /** Write-only: a non-empty value replaces the saved key. */
  api_key?: string;
  /** "" goes back to the provider's own address. */
  base_url?: string;
}

/** Where a model would run on this computer. */
export type LocalFit = 'gpu' | 'slow' | 'no';
export interface LocalModels {
  enabled: boolean;
  hardware: { ram: number; vram: number; gpu: string | null; shared_memory: boolean; disk_free: number };
  ollama: { installed: boolean; running: boolean; version: string | null; download: string };
  lmstudio: { installed: boolean; running: boolean; models: number; download: string };
  models: { name: string; label?: string | null; size: number; parameters: string | null; tools: boolean; vision: boolean; fit: LocalFit; window: number | null; model_key: string | null }[];
  ideas: { name: string; label?: string | null; about: string; size: number; fit: LocalFit }[];
  pulls: { name: string; got: number; total: number; state: 'downloading' | 'done' | 'failed'; error: string | null }[];
}

export interface SelfTest {
  local: boolean;
  report: { at: number; ok: boolean; error?: string; checks: { id: string; state: 'pass' | 'warn' | 'fail'; text: string }[] } | null;
}

export interface ProgramReview {
  program: { name: string; url: string; platform: string; handle: string };
  verdict: 'ready' | 'check' | 'not_ready' | 'out_of_scope';
  checks: { id: string; state: 'ok' | 'warn' | 'fail'; text: string }[];
}

export interface ProjectAsset {
  key: string;
  kind: 'host' | 'service' | 'url';
  host: string;
  port: number | null;
  url: string | null;
  status: number | null;
  service: string | null;
  product: string | null;
  title: string | null;
  tech: string[];
  sources: string[];
  /** nuclei hits: leads to confirm. */
  leads: string[];
  tested: Record<string, { result: 'clean' | 'finding' | 'blocked' | 'skipped'; note?: string; at: number }>;
  missing: string[];
  /** When recon first found it (seconds since the epoch). */
  first_seen?: number;
}
export interface RelatedHost {
  host: string;
  relation: 'same_site' | 'third_party' | 'excluded';
  requests: number;
  examples: string[];
}

export interface ProjectAssets {
  summary: { hosts: number; services: number; urls: number; checks_done: number; checks_expected: number; leads: number };
  assets: ProjectAsset[];
  total: number;
}

export interface NotifyChannel {
  id: string;
  label: string;
  kind: 'slack' | 'discord' | 'telegram' | 'webhook';
  /** Where it goes, never the secret part. */
  address: string;
  events: string[];
  min_severity: string;
  projects: string[];
  signed: boolean;
  created: number;
}
export interface NotifyChannels { enabled: boolean; channels: NotifyChannel[]; events?: string[]; severities?: string[] }
export interface NewNotifyChannel {
  kind: NotifyChannel['kind'];
  label: string;
  url?: string;
  token?: string;
  chat_id?: string;
  signing_secret?: string;
  events: string[];
  min_severity: string;
  projects: string[];
}

/** Model use: calls and tokens (input always estimated), per model. */
export interface Usage {
  calls: number;
  failed: number;
  input_tokens: number;
  output_tokens: number;
  failovers: number;
  models: Record<string, { calls: number; failed: number; input_tokens: number; output_tokens: number }>;
  estimated: boolean;
}

export interface ModelsList {
  default: string;
  cyberneurova: { id: string; name: string; context_tokens: number }[];
  providers: {
    key_id: string;
    provider: string;
    provider_name: string;
    label: string;
    owner: 'user' | 'company';
    models: CachedModel[];
  }[];
  /** A run on CyberNeurova's models can start (a server key, the person's own, or their plan). */
  default_ready?: boolean;
  /** What the default runs on: the person's plan, their API key, the server's key, or nothing yet. */
  source?: 'plan' | 'key' | 'server' | 'none';
  default_name?: string | null;
  default_context?: number | null;
}

/** A bug bounty program in the list (/v1/programs). */
export interface ProgramSummary {
  platform: string;
  platform_name: string;
  handle: string;
  name: string;
  url: string;
  offers_bounties: boolean;
  min_bounty: number | null;
  max_bounty: number | null;
  currency: string | null;
  private: boolean;
  /** web | network | code | os */
  sections: string[];
  web3: boolean;
  in_scope: number;
  out_of_scope: number;
  /** An in-scope asset is a protected site: sessions on it need CyberNeurova's approval. */
  protected?: 'health' | 'education' | 'government' | null;
  /** A logo is served at /v1/programs/:platform/:handle/logo. */
  logo?: boolean;
  /** The colour the platform shows the logo on. */
  logo_bg?: string | null;
  industry?: string | null;
  company?: string | null;
  /** The start of the program's description. */
  about?: string | null;
}

/** How a program runs, as its platform reports it. Each platform gives some fields. */
export interface ProgramFacts {
  managed: boolean;
  safe_harbor: string | null;
  disclosure: boolean | null;
  swag: boolean;
  response_efficiency: number | null;
  first_response_hours: number | null;
  bounty_hours: number | null;
  resolution_hours: number | null;
  requires_2fa: boolean;
  requires_terms: boolean;
  /** A bounty is paid only after an identity check. */
  kyc?: boolean;
}

export interface ProgramList {
  total: number;
  offset?: number;
  /** Programs companies run themselves that the general mix leaves out. */
  self_run?: number;
  programs: ProgramSummary[];
  fetched_at: number;
  refreshing: boolean;
  error: string | null;
  private_error: string | null;
  platforms: { id: string; name: string }[];
}

export interface ProgramAsset {
  kind: string;
  kind_label: string;
  identifier: string;
  in_scope: boolean;
  bounty: boolean | null;
  max_severity: string | null;
  instruction: string | null;
  /** The program's reward tier for it (e.g. "Tier 1"). */
  tier?: string | null;
  section: string | null;
  protected?: 'health' | 'education' | 'government' | null;
}

export interface ProgramDetail {
  summary: ProgramSummary;
  assets: ProgramAsset[];
  notes: string[];
  /** What the program forbids, when its source lists it. */
  rules?: string[];
  facts?: ProgramFacts;
  profile?: { about: string | null; website: string | null; industry: string | null; company: string | null };
  /** A target to start from, when there is one. */
  target: string | null;
  /** The scope a session starts from. */
  scope: string;
}

/** A report a program's platform has made public. */
export interface DisclosedReport {
  title: string;
  url: string;
  severity: string | null;
  weakness: string | null;
  asset: string | null;
  disclosed: string | null;
  bounty: string | null;
}

export interface PlatformAccount {
  id: string;
  platform: string;
  username: string;
  last4: string;
  created: number;
}

/** Who is signed in (/v1/me). */
/** The local app's own updates (`updater.rs`). */
export interface UpdateInfo {
  /** False on a server: the web never updates itself from the page. */
  enabled: boolean;
  version: string;
  available: { version: string; mandatory: boolean; notes: string | null } | null;
  checked: number | null;
  error: string | null;
  phase: 'idle' | 'downloading' | 'installing' | 'restarting';
  got: number;
  total: number;
  /** Why this copy can't replace itself. */
  manual: string | null;
  downloads_page: string;
}
export interface Me {
  signin_enabled: boolean;
  local: boolean;
  /** People add their own model keys here (false: the server sets every model). */
  own_keys?: boolean;
  account: { user: string; sub: string; name: string | null; email: string | null; picture: string | null; tier: string | null } | null;
}

/** One target slot: a domain or IP the person may test (/v1/slots). */
export interface Slot {
  id: string;
  target: string;
  note: string | null;
  added_at?: string;
}

export interface SlotList {
  access?: boolean;
  role?: string;
  /** A company workspace (slots shared by its people). */
  company?: boolean;
  /** May add or delete targets (owner or admin, with access). */
  can_manage?: boolean;
  paid_slots?: number;
  paid: boolean;
  tier: string | null;
  /** Slots this person may hold. */
  allowed: number;
  used: number;
  slots: Slot[];
  upgrade?: string | null;
}

export interface CompanyInput {
  name?: string;
  website?: string;
  country?: string;
  industry?: string;
  workers?: string;
  slots_wanted?: number;
  contact_role?: string;
  details?: string;
}

export interface CompanyInfo extends CompanyInput {
  id: string;
  name: string;
  kind: 'personal' | 'company';
  role?: 'owner' | 'admin' | 'member';
  members?: number;
}

/** /v1/account: account type, workspace, invites, and the country Cloudflare sees. */
export interface AccountInfo {
  account_type: 'individual' | 'company' | null;
  locale?: string | null;
  country: string | null;
  access: boolean;
  /** How the person has access: a paid plan, a company slot, a CyberNeurova API key with credit, or the local app. */
  access_via?: 'plan' | 'company' | 'key' | 'local' | null;
  /** A CyberNeurova API key is saved but has no credit left. */
  key_empty?: boolean;
  company: CompanyInfo | null;
  invites: { id: string; role: string; company: string; invited_by: string | null }[];
}

export interface CompanyInvite { id: string; email: string; role: string; created_at: string }

export interface CompanyMembers {
  role: string;
  can_manage: boolean;
  members: { user_id: string; role: string; name: string | null; email: string | null; joined_at: string; you: boolean }[];
  invites: CompanyInvite[];
}

/** One paid target slot (they stack). */
export interface PaidSlot {
  id: string;
  kind: 'shared' | 'private';
  price: number | null;
  status: 'pending' | 'active' | 'past_due' | 'cancelled' | 'expired';
  period_end: number | null;
  past_due_at: number | null;
  cancel_at_end: boolean;
  created_at: string;
  /** card renews automatically; crypto renews by paying a renewal invoice */
  method?: 'card' | 'crypto';
  /** link to pay a pending crypto renewal (only while past_due) */
  pay_url?: string | null;
}

export interface BillingInfo {
  enabled: boolean;
  required?: boolean;
  can_run?: boolean;
  checkout_url?: string | null;
  plan?: { plan: string; status: string; period_end: number | null; past_due_at: number | null } | null;
  slots?: PaidSlot[];
  can_buy?: boolean;
  /** This server can sell slots. */
  slots_open?: boolean;
  slot_prices?: { shared: number; private: number; currency: string };
}

/** A site's browser session a project keeps (counts only, never values). */
export interface BrowserSession {
  origin: string;
  site: string;
  cookies: number;
  stored: number;
  /** Seconds since the epoch. */
  saved: number;
}
