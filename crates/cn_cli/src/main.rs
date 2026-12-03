//! `cnsecurity` — the command-line host for the core engine.
//!
//! Runs one durable mission (plan → execute → verify → report), optionally
//! inside the Docker sandbox. The model gateway is the CyberNeurova OpenRoute
//! endpoint, authenticated by `CN_API_KEY`; nothing here is web/UI code.
//!
//! ```text
//! CN_API_KEY=... cnsecurity --objective "Fix the failing test" --workdir ./run
//! CN_API_KEY=... cnsecurity --objective "Review this repo" --pack research-code \
//!     --workdir ./engagement --input ./checkout
//! cnsecurity --resume --workdir ./engagement
//! ```

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use cn_core::auth::inference::ChatCompletionsClient;
use cn_core::chat::types::ChatSurface;
use cn_core::engine::{HeadlessConfig, PermissionDecision, PermissionHandler, RunMode};
use cn_core::identity;
use cn_core::mission::{
    run_mission, GeneralistProfile, HeadlessAgent, MissionAgent, MissionEvent, MissionLimits,
    MissionProfile, MissionSpec, MissionState, MissionStore, Phase, StepKind, StopReason,
};
use cn_core::sandbox::docker::with_container;
use cn_core::sandbox::user::UserSandbox;
use cn_core::tools::completer::ApiKeyCompleter;
use cn_core::tools::ToolMode;
use cn_security::{Domain, Mode, SecurityProfile};

mod approvals;
mod bench;
mod chat;
mod console;
mod keys;
mod models;
mod remote;

const DEFAULT_API_BASE: &str = "https://openroute.cyberneurova.com";
const DEFAULT_MODEL: &str = "cyberneurova/glm5.3";

#[derive(Debug, Default)]
struct Args {
    objective: Option<String>,
    objective_file: Option<PathBuf>,
    workdir: Option<PathBuf>,
    pack: Option<String>,
    inputs: Vec<String>,
    target: Option<String>,
    scope: Option<String>,
    model: Option<String>,
    plan_model: Option<String>,
    api_base: Option<String>,
    api_key_file: Option<PathBuf>,
    /// Use a model provider with the user's own key instead of the gateway.
    provider: Option<String>,
    /// That provider's API address (another region, a proxy, a local server).
    provider_base: Option<String>,
    /// Print the provider's models for this key, then exit.
    list_models: bool,
    config: Option<PathBuf>,
    max_tasks: Option<usize>,
    max_parallel: Option<usize>,
    max_steps: Option<usize>,
    max_output_tokens: Option<u32>,
    time_budget_secs: Option<u64>,
    sandbox: Option<bool>,
    require_verified: bool,
    allow_command_checks: bool,
    resume: bool,
    /// How much the run may do without asking (see `RunMode`).
    mode: Option<String>,
    /// With `--resume`: approve a plan that is waiting for it.
    approve: bool,
    /// With `--resume`: try again the goals a failed mission could not complete.
    retry: bool,
    check: bool,
    no_network: bool,
    quiet: bool,
    help: bool,
    /// Codes from CyberNeurova support for protected sites (`approvals`).
    approval_codes: Vec<String>,
    /// Requests per second to one host from the sandbox's programs.
    requests_per_second: Option<f64>,
}

#[derive(serde::Deserialize, Default)]
struct CliFile {
    #[serde(default)]
    api: CliApi,
    #[serde(default)]
    models: CliModels,
    #[serde(default)]
    engine: CliEngine,
}

#[derive(serde::Deserialize, Default)]
struct CliApi {
    base: Option<String>,
    key: Option<String>,
    key_env: Option<String>,
    key_file: Option<PathBuf>,
}

#[derive(serde::Deserialize, Default)]
struct CliModels {
    worker: Option<String>,
    planner: Option<String>,
}

#[derive(serde::Deserialize, Default)]
struct CliEngine {
    max_output_tokens: Option<u32>,
    time_budget_secs: Option<u64>,
    max_tasks: Option<usize>,
    max_parallel: Option<usize>,
    max_steps: Option<usize>,
    sandbox: Option<bool>,
    /// Requests per second to one host from the sandbox's programs (0: no pacing).
    requests_per_second: Option<f64>,
}

impl CliFile {
    fn merge(&mut self, other: CliFile) {
        if other.api.base.is_some() {
            self.api.base = other.api.base;
        }
        if other.api.key.is_some() {
            self.api.key = other.api.key;
        }
        if other.api.key_env.is_some() {
            self.api.key_env = other.api.key_env;
        }
        if other.api.key_file.is_some() {
            self.api.key_file = other.api.key_file;
        }
        if other.models.worker.is_some() {
            self.models.worker = other.models.worker;
        }
        if other.models.planner.is_some() {
            self.models.planner = other.models.planner;
        }
        self.engine.max_output_tokens = other.engine.max_output_tokens.or(self.engine.max_output_tokens);
        self.engine.time_budget_secs = other.engine.time_budget_secs.or(self.engine.time_budget_secs);
        self.engine.max_tasks = other.engine.max_tasks.or(self.engine.max_tasks);
        self.engine.max_parallel = other.engine.max_parallel.or(self.engine.max_parallel);
        self.engine.max_steps = other.engine.max_steps.or(self.engine.max_steps);
        self.engine.sandbox = other.engine.sandbox.or(self.engine.sandbox);
        self.engine.requests_per_second = other.engine.requests_per_second.or(self.engine.requests_per_second);
    }
}

fn usage() -> String {
    format!(
        "\
cnsecurity — run a CN Security mission on the core engine.

USAGE:
  cnsecurity --objective <text> [options]
  cnsecurity --objective-file <path> [options]
  cnsecurity --resume --workdir <dir> [options]

OPTIONS:
  --config <path>           Config file (default: config.local.toml, then config.toml)
  --workdir <dir>           Mission folder (default: current directory)
  --pack <id>               generalist (default), offensive-web, offensive-network,
                            research-code, defensive-web, defensive-network,
                            defensive-code, or security:<mode>:<domain>
  --target <value>          Authorized target (also fills scope input)
  --scope <value>           Authorized scope / rules of engagement
  --input <text>            Extra input/constraint; repeatable
  --model <id>              Worker model (env CN_MODEL; default {DEFAULT_MODEL})
  --plan-model <id>         Planner model (env CN_PLAN_MODEL; default: worker)
  --api-base <url>          Gateway base (env CN_API_BASE; default {DEFAULT_API_BASE})
  --api-key-file <path>     Read the service key from a file (else CN_API_KEY)
                            A private config.local.toml may hold [api] key instead.
  --provider <id>           Use your own key with a model provider instead (env
                            CN_PROVIDER): anthropic, openai, google, xai, mistral,
                            deepseek, moonshot, qwen, zhipu, openrouter, bedrock, azure,
                            groq, together, fireworks, cerebras, deepinfra, cohere,
                            minimax, custom, custom-anthropic, ollama, lmstudio.
                            The key: CN_PROVIDER_KEY or the provider's usual
                            variable (ANTHROPIC_API_KEY, OPENAI_API_KEY, …), or
                            --api-key-file. --model is the provider's model name.
  --provider-base <url>     The provider's API address (env CN_PROVIDER_BASE);
                            required for custom, e.g. http://127.0.0.1:11434/v1
  --list-models             With --provider: list the models this key can use
  --mode <mode>             How much it may do without asking (default auto):
                              plan         make the plan, then wait for --approve
                              ask          every change asks first
                              manual-edit  every file edit asks; commands run
                              auto         works alone; destructive actions ask
                              bypass       nothing asks
  --max-tasks <n>           Total tasks, including splits and fixes (default 30)
  --max-parallel <n>        Subtasks of one goal run at once (default 2)
  --max-steps <n>           Runaway backstop, model calls per run (default 400).
                            Reaching it pauses the mission; --resume continues.
  --time-budget-secs <n>    Pause the run after this long (default: no limit)
  --max-output-tokens <n>   Per model call (default 4096)
  --sandbox                 Run ShellExec in a persistent per-workdir Docker sandbox
  --no-sandbox              Run on the host (default for generalist; security defaults on)
  --require-verified        A rejected task fails the mission
  --allow-command-checks    Let a plan use command checks (runs in the sandbox by default)
  --resume                  Continue the mission already in --workdir
  --approve                 With --resume: approve the plan and start the work
  --retry                   With --resume: try the uncompleted goals of a failed
                            mission again (finished goals are kept)
  --check                   Validate config/key/model discovery, then exit
  --quiet                   Only the final summary
  --requests-per-second <n> Requests a second to one host from the sandbox's
                            programs (default 10; 0: no pacing). Their traffic
                            is saved as traffic-<time>.har in the workdir.
  --approval <code>         An approval from support@cyberneurova.com for a
                            hospital, school or government site; repeatable
  -h, --help

ENV:
  CN_API_KEY (required without --provider), CN_API_KEY_FILE, CN_MODEL,
  CN_PLAN_MODEL, CN_API_BASE, CN_SANDBOX_IMAGE, CN_PROVIDER, CN_PROVIDER_KEY,
  CN_PROVIDER_BASE
"
    )
}

fn parse_args_from<I: Iterator<Item = String>>(mut iter: I) -> Result<Args> {
    let mut a = Args::default();
    while let Some(flag) = iter.next() {
        let mut value = |name: &str| -> Result<String> {
            iter.next()
                .with_context(|| format!("{name} needs a value"))
        };
        match flag.as_str() {
            "-h" | "--help" => a.help = true,
            "--objective" => a.objective = Some(value("--objective")?),
            "--objective-file" => a.objective_file = Some(PathBuf::from(value("--objective-file")?)),
            "--workdir" => a.workdir = Some(PathBuf::from(value("--workdir")?)),
            "--pack" => a.pack = Some(value("--pack")?),
            "--input" => a.inputs.push(value("--input")?),
            "--target" => a.target = Some(value("--target")?),
            "--scope" => a.scope = Some(value("--scope")?),
            "--model" => a.model = Some(value("--model")?),
            "--plan-model" => a.plan_model = Some(value("--plan-model")?),
            "--api-base" => a.api_base = Some(value("--api-base")?),
            "--api-key-file" => a.api_key_file = Some(PathBuf::from(value("--api-key-file")?)),
            "--provider" => a.provider = Some(value("--provider")?),
            "--provider-base" => a.provider_base = Some(value("--provider-base")?),
            "--list-models" => a.list_models = true,
            "--config" => a.config = Some(PathBuf::from(value("--config")?)),
            "--max-tasks" => a.max_tasks = Some(value("--max-tasks")?.parse()?),
            "--max-parallel" => a.max_parallel = Some(value("--max-parallel")?.parse()?),
            "--max-steps" => a.max_steps = Some(value("--max-steps")?.parse()?),
            "--time-budget-secs" => a.time_budget_secs = Some(value("--time-budget-secs")?.parse()?),
            "--max-output-tokens" => {
                a.max_output_tokens = Some(value("--max-output-tokens")?.parse()?)
            }
            "--sandbox" => a.sandbox = Some(true),
            "--no-sandbox" => a.sandbox = Some(false),
            "--require-verified" => a.require_verified = true,
            "--allow-command-checks" => a.allow_command_checks = true,
            "--resume" => a.resume = true,
            "--mode" => a.mode = Some(value("--mode")?),
            "--approve" => a.approve = true,
            "--retry" => a.retry = true,
            "--check" => a.check = true,
            "--no-network" => a.no_network = true,
            "--quiet" => a.quiet = true,
            "--approval" => a.approval_codes.push(value("--approval")?),
            "--requests-per-second" => {
                let r: f64 = value("--requests-per-second")?.parse()?;
                if !(r.is_finite() && r >= 0.0) {
                    bail!("--requests-per-second must be 0 (no pacing) or more");
                }
                a.requests_per_second = Some(r);
            }
            other => bail!("unknown option {other:?} (try --help)"),
        }
    }
    Ok(a)
}

fn parse_mode(s: &str) -> Option<Mode> {
    match s {
        "offensive" => Some(Mode::Offensive),
        "defensive" => Some(Mode::Defensive),
        "research" => Some(Mode::Research),
        _ => None,
    }
}

fn parse_domain(s: &str) -> Option<Domain> {
    match s {
        "web" | "web-pentest" => Some(Domain::Web),
        "network" | "networking" => Some(Domain::Network),
        "code" | "reverse-engineering" | "code-analysis" => Some(Domain::Code),
        "os" | "mobile" => Some(Domain::Os),
        _ => None,
    }
}

/// Resolve a pack name. `generalist` is the core's own pack; everything else is
/// a security mode × domain. Legacy profile names are kept as aliases.
#[cfg(test)]
fn resolve_pack(name: &str) -> Result<(Box<dyn MissionProfile>, bool)> {
    resolve_pack_with(name, &[])
}

/// A pack by name; a security pack carries the run's protected-site approvals.
fn resolve_pack_with(
    name: &str,
    site_approvals: &[cn_security::protected::Approval],
) -> Result<(Box<dyn MissionProfile>, bool)> {
    let name = name.trim();
    if name.eq_ignore_ascii_case("generalist") || name.is_empty() {
        return Ok((Box::new(GeneralistProfile), false));
    }
    // Legacy profile names (all hyphenated, so check them first).
    let legacy = match name {
        "web-pentest" => Some((Mode::Offensive, Domain::Web)),
        "networking" => Some((Mode::Offensive, Domain::Network)),
        // Each old name keeps the pack it used to load (see `cn_security`'s
        // `pack_source`): reverse-engineering is the offensive code pack.
        "reverse-engineering" => Some((Mode::Offensive, Domain::Code)),
        "code-analysis" => Some((Mode::Research, Domain::Code)),
        _ => None,
    };
    let (mode, domain) = if let Some(pair) = legacy {
        pair
    } else if let Some(rest) = name.strip_prefix("security:") {
        let mut parts = rest.split(':');
        let mode = parts.next().and_then(parse_mode);
        let domain = parts.next().and_then(parse_domain);
        match (mode, domain, parts.next()) {
            (Some(m), Some(d), None) => (m, d),
            _ => bail!("bad security pack {name:?}: want security:<offensive|defensive|research>:<web|network|code|os>"),
        }
    } else if let Some((mode, domain)) = name.split_once('-') {
        match (parse_mode(mode), parse_domain(domain)) {
            (Some(m), Some(d)) => (m, d),
            _ => bail!("unknown pack {name:?} (try --help)"),
        }
    } else {
        bail!("unknown pack {name:?} (try --help)");
    };
    Ok((Box::new(SecurityProfile::new(mode, domain).with_approvals(site_approvals.to_vec())), true))
}

/// The environment variable a provider's key is usually kept in.
fn provider_key_env(provider: &str) -> Option<&'static str> {
    Some(match provider {
        "anthropic" => "ANTHROPIC_API_KEY",
        "openai" => "OPENAI_API_KEY",
        "google" => "GEMINI_API_KEY",
        "xai" => "XAI_API_KEY",
        "mistral" => "MISTRAL_API_KEY",
        "deepseek" => "DEEPSEEK_API_KEY",
        "moonshot" => "MOONSHOT_API_KEY",
        "qwen" => "DASHSCOPE_API_KEY",
        "zhipu" => "ZAI_API_KEY",
        "openrouter" => "OPENROUTER_API_KEY",
        _ => return None,
    })
}

/// The provider account `--provider` asks for, with its key and address, or
/// `None` when the run uses the gateway.
fn resolve_provider(args: &Args) -> Result<Option<cn_core::providers::ProviderConfig>> {
    let env = |k: &str| std::env::var(k).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let Some(id) = args.provider.clone().or_else(|| env("CN_PROVIDER")) else {
        return Ok(None);
    };
    let id = id.trim().to_ascii_lowercase();
    if cn_core::providers::spec(&id).is_none() {
        let known: Vec<&str> = cn_core::providers::PROVIDERS.iter().map(|p| p.id).collect();
        bail!("unknown --provider {id:?} (one of: {})", known.join(", "));
    }
    let key = match &args.api_key_file {
        Some(path) => Some(read_key_file(path)?),
        None => env("CN_PROVIDER_KEY").or_else(|| provider_key_env(&id).and_then(env)),
    };
    let key = match key {
        Some(k) => k,
        // A local server may need no key.
        None if cn_core::providers::spec(&id).is_some_and(|s| s.kind.keyless()) => String::new(),
        None => bail!(
            "no key for {id}: set CN_PROVIDER_KEY{}, or use --api-key-file",
            provider_key_env(&id).map(|v| format!(" or {v}")).unwrap_or_default()
        ),
    };
    let mut cfg = cn_core::providers::ProviderConfig::new(id, key);
    if let Some(base) = args.provider_base.clone().or_else(|| env("CN_PROVIDER_BASE")) {
        cfg = cfg.with_base_url(base);
    }
    cfg.base().map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(Some(cfg))
}

fn read_key_file(path: &Path) -> Result<String> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read API key file {}", path.display()))?;
    let key = raw.trim().to_string();
    if key.is_empty() {
        bail!("API key file {} is empty", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                eprintln!(
                    "cnsecurity: warning: {} is group/world readable (mode {:o}); prefer 0600",
                    path.display(),
                    mode & 0o777
                );
            }
        }
    }
    Ok(key)
}

fn ensure_private_config(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .with_context(|| format!("stat config file {}", path.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            bail!(
                "inline [api] key in {} is group/world readable (mode {:o}); chmod 600 it, or use [api] key_file / an environment variable",
                path.display(),
                mode & 0o777
            );
        }
    }
    #[cfg(not(unix))]
    {
        eprintln!(
            "cnsecurity: warning: inline API key in {} — restrict the file permissions yourself",
            path.display()
        );
    }
    Ok(())
}

fn read_cli_file(path: &Path) -> Result<CliFile> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read config file {}", path.display()))?;
    toml::from_str(&raw).with_context(|| format!("parse config file {}", path.display()))
}

/// Base `config.toml` then `config.local.toml` (local wins), from next to the
/// binary or the app's home folder. `--config` / `CN_CONFIG` selects one file.
/// Returns the file that supplied an inline key.
///
/// The current folder is NOT searched: this tool is run from whatever folder
/// the user is in, and a `config.toml` there (say, in a project they cloned)
/// could send their API key to a gateway of its choosing.
fn load_cli_file(explicit: Option<&Path>) -> Result<(CliFile, Option<PathBuf>)> {
    if let Some(path) = explicit {
        return Ok((read_cli_file(path)?, Some(path.to_path_buf())));
    }
    if let Some(path) = std::env::var_os("CN_CONFIG") {
        let path = PathBuf::from(path);
        return Ok((read_cli_file(&path)?, Some(path)));
    }
    for path in cn_web::ignored_cwd_configs() {
        eprintln!(
            "cnsecurity: note: {} in the current folder was not loaded. Config is read from next \
             to the binary or the app home folder; use --config to choose this file.",
            path.display()
        );
    }
    load_cli_files_from(&cn_web::user_config_dirs())
}

fn load_cli_files_from(dirs: &[PathBuf]) -> Result<(CliFile, Option<PathBuf>)> {
    let find = |name: &str| dirs.iter().map(|d| d.join(name)).find(|p| p.is_file());
    let base = find("config.toml");
    let local = find("config.local.toml");

    let mut cfg = CliFile::default();
    let mut base_has_key = false;
    if let Some(path) = &base {
        let parsed = read_cli_file(path)?;
        base_has_key = parsed.api.key.is_some();
        cfg.merge(parsed);
    }
    let mut key_source = None;
    if let Some(path) = &local {
        let parsed = read_cli_file(path)?;
        if parsed.api.key.is_some() || parsed.api.key_file.is_some() {
            key_source = Some(path.clone());
        }
        cfg.merge(parsed);
    }
    if key_source.is_none() && base_has_key {
        key_source = base;
    }
    Ok((cfg, key_source))
}

/// The gateway base: flag, then `CN_API_BASE`, then the config file, then the
/// default. It carries the API key, so it must be https; plain http is allowed
/// only to this machine.
fn resolve_api_base(args: &Args, file: &CliFile) -> Result<String> {
    let base = args
        .api_base
        .clone()
        .or_else(|| std::env::var("CN_API_BASE").ok().filter(|s| !s.trim().is_empty()))
        .or_else(|| file.api.base.clone().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| DEFAULT_API_BASE.to_string());
    check_api_base(&base)?;
    Ok(base)
}

fn check_api_base(base: &str) -> Result<()> {
    let url = url::Url::parse(base.trim()).with_context(|| format!("api base {base:?} is not a URL"))?;
    let loopback = match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    match url.scheme() {
        "https" => Ok(()),
        "http" if loopback => Ok(()),
        _ => bail!("api base {base:?} must be https (http is allowed only for localhost): it is sent the API key"),
    }
}

fn resolve_api_key(
    args: &Args,
    cfg: &CliFile,
    key_source: Option<&Path>,
) -> Result<String> {
    if let Some(path) = &args.api_key_file {
        return read_key_file(path);
    }
    let env_name = cfg.api.key_env.as_deref().unwrap_or("CN_API_KEY");
    if let Ok(key) = std::env::var(env_name) {
        let key = key.trim();
        if !key.is_empty() {
            return Ok(key.to_string());
        }
    }
    if let Some(path) = std::env::var_os("CN_API_KEY_FILE") {
        return read_key_file(&PathBuf::from(path));
    }
    if let Some(raw) = &cfg.api.key_file {
        let path = if raw.is_relative() {
            key_source
                .and_then(|p| p.parent())
                .map(|dir| dir.join(raw))
                .unwrap_or_else(|| raw.clone())
        } else {
            raw.clone()
        };
        return read_key_file(&path);
    }
    if let Some(key) = cfg.api.key.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
        let Some(source) = key_source else {
            bail!("an inline [api] key needs a config file");
        };
        ensure_private_config(source)?;
        return Ok(key.to_string());
    }
    bail!(
        "no API key: set {env_name}, use --api-key-file / CN_API_KEY_FILE, \
         or put [api] key in a private config.local.toml (chmod 600)"
    )
}

/// Planner calls use the cheap plan model; everything else uses the worker.
struct SplitAgent {
    plan: HeadlessAgent,
    work: HeadlessAgent,
}

#[async_trait]
impl MissionAgent for SplitAgent {
    async fn step(&self, kind: StepKind, prompt: &str, workdir: &Path) -> Result<String, String> {
        match kind {
            StepKind::Plan | StepKind::Decompose | StepKind::Adapt => self.plan.step(kind, prompt, workdir).await,
            _ => self.work.step(kind, prompt, workdir).await,
        }
    }

    async fn step_with(
        &self,
        kind: StepKind,
        prompt: &str,
        workdir: &Path,
        policy: &cn_core::mission::StepPolicy,
    ) -> Result<String, String> {
        match kind {
            StepKind::Plan | StepKind::Decompose | StepKind::Adapt => {
                self.plan.step_with(kind, prompt, workdir, policy).await
            }
            _ => self.work.step_with(kind, prompt, workdir, policy).await,
        }
    }
}

fn read_objective(args: &Args) -> Result<Option<String>> {
    match (&args.objective, &args.objective_file) {
        (Some(_), Some(_)) => bail!("use --objective or --objective-file, not both"),
        (Some(text), None) => Ok(Some(text.clone())),
        (None, Some(path)) => {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("read objective file {}", path.display()))?;
            Ok(Some(text))
        }
        (None, None) => Ok(None),
    }
}

fn launcher_usage() -> String {
    let mut text = "\
cnsecurity — CN Security

USAGE:
  cnsecurity [chat] [-p PROJECT] [--cloud]               Talk to the agent in the terminal
  cnsecurity status [--cloud]                             What's running and waiting for you
  cnsecurity projects | sessions | findings | report      Lists and reports (--json, -p PROJECT)
  cnsecurity brief -p PROJECT [--target T ...]            A project's targets, out of scope, instructions
  cnsecurity models                                       Connect and choose models (menu)
  cnsecurity keys [add PROVIDER | test N | remove N]      The model keys runs use
  cnsecurity login | logout | whoami                      Your CyberNeurova account
  cnsecurity serve [--bind 127.0.0.1:7700] [--no-open]   Open the local web UI
  cnsecurity mission --objective <text> [options]        Run in the terminal
  cnsecurity update [--check]                            Install the newest version (--check only looks)
  cnsecurity doctor [--no-network]                       Layer/config/sandbox check
  cnsecurity approvals --help                            Protected-site approvals
  cnsecurity bench --suite bench/juice-shop.toml         Score against known flaws
  cnsecurity mission --help                             Mission options

The web UI and the mission runner use the same engine. `serve` is local-only:
it binds loopback, runs single-user, and opens your browser.
"
    .to_string();
    // The Lite app is in CN Security's own builds only.
    if cfg!(feature = "cloud") {
        text = text.replacen(
            "  cnsecurity mission --objective",
            "  cnsecurity lite [--bind 127.0.0.1:7701] [--no-open]    The Lite app: runs on CN Security's servers\n  cnsecurity mission --objective",
            1,
        );
    }
    text
}

fn parse_serve_args(args: &[String]) -> Result<(std::net::SocketAddr, bool)> {
    let mut bind = "127.0.0.1:7700".to_string();
    let mut open = true;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" => {
                i += 1;
                bind = args.get(i).context("--bind needs an address")?.clone();
            }
            "--no-open" => open = false,
            other => bail!("unknown serve option {other:?}"),
        }
        i += 1;
    }
    let addr: std::net::SocketAddr = bind
        .parse()
        .with_context(|| format!("invalid --bind address {bind:?}"))?;
    if !addr.ip().is_loopback() {
        bail!(
            "cnsecurity serve is local-only; bind a loopback address (got {addr}). \
             Use the cn_web server for a remote deployment."
        );
    }
    Ok((addr, open))
}

fn open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let mut command = {
        let mut c = std::process::Command::new("open");
        c.arg(url);
        c
    };
    #[cfg(target_os = "windows")]
    let mut command = {
        let mut c = std::process::Command::new("cmd");
        c.args(["/C", "start", "", url]);
        c
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut command = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(url);
        c
    };
    if let Err(e) = command.status() {
        eprintln!("cnsecurity: could not open a browser ({e}); open {url} yourself");
    }
}

/// Whether a CN Security `serve` already answers at `addr`.
async fn already_serving(addr: std::net::SocketAddr) -> bool {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let Ok(client) = reqwest::Client::builder().timeout(Duration::from_secs(2)).build() else { return false };
    let Ok(r) = client.get(format!("http://{addr}/v1/me")).header(cn_web::local_key::HEADER, cn_web::local_key::key()).send().await else {
        return false;
    };
    r.json::<serde_json::Value>().await.is_ok_and(|v| v["local"].as_bool() == Some(true))
}

async fn serve(args: &[String]) -> Result<i32> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", launcher_usage());
        return Ok(0);
    }
    let (addr, open) = parse_serve_args(args)?;
    if addr.port() == 0 {
        // A UI without a known port cannot be opened; still useful for tests.
        eprintln!("cnsecurity: dynamic port requested; open the address from the server log");
    } else {
        // The API answers only with this computer's key; the link carries it once.
        let url = cn_web::local_key::open_url(&format!("http://{addr}"));
        if already_serving(addr).await {
            eprintln!("CN Security is already running: opening it at {url}");
            if open {
                open_browser(&url);
            }
            return Ok(0);
        }
        eprintln!("CN Security is running at {url}");
        if !cn_web::has_web_ui() {
            eprintln!("cnsecurity: WARNING: {}", cn_web::NO_WEB_UI);
        }
        eprintln!("Press Ctrl-C to stop. Local single-user mode: only a browser opened with that link can use it.");
        if open {
            let url = url.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(900)).await;
                open_browser(&url);
            });
        }
    }
    cn_web::run_with(Some(addr), true).await?;
    Ok(0)
}

/// The terminal app and its one-shot commands.
async fn terminal(cmd: &str, args: &[String]) -> Result<i32> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    // The engine's own logging stays out of the conversation (errors only).
    let _ = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("off")).try_init();
    match cmd {
        "chat" => {
            let r = chat::chat(args).await;
            chat::restore_terminal();
            r
        }
        "login" | "logout" | "whoami" => chat::account(cmd).await,
        "keys" => keys::keys(args).await,
        "models" => models::models(args).await,
        _ => chat::one_shot(cmd, args).await,
    }
}

/// The Lite app: the UI on this computer, the runs on CN Security's servers.
#[cfg(feature = "cloud")]
async fn lite(args: &[String]) -> Result<i32> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", launcher_usage());
        return Ok(0);
    }
    let mut args = args.to_vec();
    // Its own default port, so it can run beside `serve`.
    if !args.iter().any(|a| a == "--bind") {
        args.extend(["--bind".to_string(), "127.0.0.1:7701".to_string()]);
    }
    let (addr, open) = parse_serve_args(&args)?;
    let cfg = cn_web::cloud_account::LiteConfig::from_env(addr);
    let url = cn_web::local_key::open_url(&format!("http://{addr}"));
    eprintln!("CN Security Lite is running at {url} (runs on {})", cfg.cloud);
    if !cn_web::has_web_ui() {
        eprintln!("cnsecurity: WARNING: {}", cn_web::NO_WEB_UI);
    }
    eprintln!("Press Ctrl-C to stop.");
    if open {
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(900)).await;
            open_browser(&url);
        });
    }
    cn_web::lite::run_lite(cfg).await?;
    Ok(0)
}

async fn doctor(argv: &[String]) -> Result<i32> {
    // CN Security's own names (home folder, sandbox and volume names), as the
    // other commands use; without it the checks below would look at the desktop app's.
    identity::set_identity(cn_security::identity());
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    if argv.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", launcher_usage());
        return Ok(0);
    }
    let args = parse_args_from(argv.iter().cloned())?;
    let (file, key_source) = load_cli_file(args.config.as_deref())?;
    let api_base = resolve_api_base(&args, &file)?;
    let identity = cn_security::identity();

    println!("CN Security doctor");
    println!("  identity : {} (home {}, bridge :{})", identity.display_name, identity.home_dir_name, identity.bridge_port);
    println!("  config   : {}", if args.config.is_some() { "explicit" } else { "discovered" });
    println!("  api base : {api_base}");
    println!("  version  : {}", cn_web::updater::VERSION);
    if cn_web::has_web_ui() {
        println!("  web UI   : OK (built in)");
    } else {
        println!("  web UI   : MISSING — {}", cn_web::NO_WEB_UI);
    }

    let key = resolve_api_key(&args, &file, key_source.as_deref());
    let mut ok = true;
    match &key {
        Ok(_) => println!("  key      : OK"),
        Err(e) => {
            ok = false;
            println!("  key      : FAIL — {e}");
        }
    }

    if !args.no_network {
        if let Ok(key) = &key {
            match cn_core::models::learn_gateway_models(&api_base, key).await {
                Ok(n) => println!("  models   : OK — {n} learned"),
                Err(e) => {
                    ok = false;
                    println!("  models   : FAIL — {e}");
                }
            }
        }
    } else {
        println!("  models   : skipped (--no-network)");
    }

    let image = identity
        .env("SANDBOX_IMAGE")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| cn_core::sandbox::docker::DEFAULT_IMAGE.to_string());
    let docker = tokio::process::Command::new("docker")
        .args(["version", "--format", "{{.Server.Version}}"])
        .output()
        .await;
    match docker {
        Ok(out) if out.status.success() => {
            println!("  docker   : OK — server {}", String::from_utf8_lossy(&out.stdout).trim());
            let inspect = tokio::process::Command::new("docker")
                .args(["image", "inspect", &image, "--format", "{{.Size}}"])
                .output()
                .await;
            match inspect {
                Ok(out) if out.status.success() => {
                    let bytes: u64 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap_or(0);
                    println!("  image    : OK — {image} ({} MB)", bytes / 1_000_000);
                    report_sandbox_tools(&image).await;
                    report_unused_home_volumes().await;
                }
                _ => match cn_security::sandbox_image_source().filter(|s| s.local == image) {
                    Some(src) => println!("  image    : WARN — {image} missing; downloaded from {} on the first run", src.pull),
                    None => println!("  image    : WARN — {image} missing (build: docker build -t {image} -f sandbox/Dockerfile sandbox)"),
                },
            }
        }
        _ => println!("  docker   : WARN — not reachable (generalist host mode still works)"),
    }

    println!("  layers   :");
    println!("    L0 core      READY  — mission harness, tool runtime, identity, Docker sandbox");
    println!(
        "    L1 connectors READY — model gateway, ~55 tools + {} shared L1 capabilities,",
        cn_capabilities::tools().len()
    );
    println!("                          persistent user sandbox");
    println!("    L2 security  PARTIAL — packs + FindingsWrite/Read + ScopeGuard (URL/domain/IP/CIDR/ShellExec);");
    println!("                          defensive/research packs and quotas remain");
    println!("    L3 hosts     CLI READY — mission + serve + doctor; web still legacy");
    println!("  packs    :");
    for (mode, domain) in [
        (Mode::Offensive, Domain::Web),
        (Mode::Offensive, Domain::Network),
        (Mode::Offensive, Domain::Code),
        (Mode::Offensive, Domain::Os),
        (Mode::Defensive, Domain::Web),
        (Mode::Defensive, Domain::Network),
        (Mode::Defensive, Domain::Code),
        (Mode::Defensive, Domain::Os),
        (Mode::Research, Domain::Web),
        (Mode::Research, Domain::Network),
        (Mode::Research, Domain::Code),
        (Mode::Research, Domain::Os),
    ] {
        let p = SecurityProfile::new(mode, domain);
        println!(
            "    {}  {}",
            p.pack(),
            if p.has_domain_pack() { "[domain pack]" } else { "[generic]" }
        );
    }
    if ok {
        println!("doctor: OK (L2 gaps above are the next build)");
        Ok(0)
    } else {
        println!("doctor: FAIL");
        Ok(1)
    }
}

/// Sandbox home volumes no container uses: what old workspaces left. Listed with
/// the command to remove them, never removed here (they hold installed tools and
/// settings someone may want).
async fn report_unused_home_volumes() {
    let app = cn_security::identity().app_id;
    let prefix = format!("{app}-home-");
    let Ok(out) = tokio::process::Command::new("docker")
        .args(["volume", "ls", "--quiet", "--filter", &format!("name={prefix}")])
        .output()
        .await
    else {
        return;
    };
    let mut unused = Vec::new();
    for name in String::from_utf8_lossy(&out.stdout).lines().map(str::trim).filter(|n| n.starts_with(&prefix)) {
        let users = tokio::process::Command::new("docker")
            .args(["ps", "-a", "--quiet", "--filter", &format!("volume={name}")])
            .output()
            .await
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        if users.is_empty() {
            unused.push(name.to_string());
        }
    }
    if unused.is_empty() {
        println!("  volumes  : OK — no unused sandbox home volumes");
    } else {
        println!("  volumes  : {} unused sandbox home volume(s) from earlier workspaces; to remove them:", unused.len());
        println!("               docker volume rm {}", unused.join(" "));
    }
}

/// Which of the expected assessment tools the sandbox image has. A missing tool
/// is a warning, not a failure: some are left out on purpose (see each note).
async fn report_sandbox_tools(image: &str) {
    use cn_security::sandbox_tools::{check_script, missing_from, SANDBOX_TOOLS};
    let run = tokio::process::Command::new("docker")
        .args(["run", "--rm", "--network", "none", "--entrypoint", "sh", image, "-c", &check_script()])
        .output()
        .await;
    let Some(out) = run.ok().filter(|o| o.status.success()) else {
        println!("  tools    : WARN — could not run the image to check its tools");
        return;
    };
    let missing = missing_from(&String::from_utf8_lossy(&out.stdout));
    let total = SANDBOX_TOOLS.len();
    if missing.is_empty() {
        println!("  tools    : OK — all {total} assessment tools present");
        return;
    }
    println!("  tools    : WARN — {}/{total} present; missing:", total - missing.len());
    for t in missing {
        let note = if t.note.is_empty() { String::new() } else { format!(" ({})", t.note) };
        println!("               {} [{}]{note}", t.name, t.area);
    }
}

async fn mission_command(argv: Vec<String>) -> Result<i32> {
    // CN Security's local namespaces (data dir, keyring, bridge) — never the
    // CyberNeurova Desktop ones, even when both are installed.
    identity::set_identity(cn_security::identity());
    cn_security::use_release_sandbox_image();
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let args = parse_args_from(argv.into_iter())?;
    if args.help {
        print!("{}", usage());
        return Ok(0);
    }
    let (file, key_source) = load_cli_file(args.config.as_deref())?;
    let provider = resolve_provider(&args)?;
    if args.list_models {
        let Some(cfg) = &provider else { bail!("--list-models goes with --provider") };
        let models = cn_core::providers::list_models(cfg).await.map_err(|e| anyhow::anyhow!(e.user_facing()))?;
        for m in &models {
            println!("{:<48} {:>9} ctx {:>7} out{}", m.id, m.context_tokens, m.max_output_tokens, m.name.as_deref().map(|n| format!("  {n}")).unwrap_or_default());
        }
        eprintln!("cnsecurity: {} model(s) at {}", models.len(), cfg.provider);
        return Ok(0);
    }
    // With a provider the gateway key is not needed.
    let key = if provider.is_some() { String::new() } else { resolve_api_key(&args, &file, key_source.as_deref())? };

    let api_base = resolve_api_base(&args, &file)?;
    let model = args
        .model
        .clone()
        .or_else(|| std::env::var("CN_MODEL").ok().filter(|s| !s.trim().is_empty()))
        .or_else(|| file.models.worker.clone().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| DEFAULT_MODEL.to_string());
    let plan_model = args
        .plan_model
        .clone()
        .or_else(|| std::env::var("CN_PLAN_MODEL").ok().filter(|s| !s.trim().is_empty()))
        .or_else(|| file.models.planner.clone().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| model.clone());

    let named_model = args.model.is_some()
        || std::env::var("CN_MODEL").is_ok_and(|m| !m.trim().is_empty())
        || file.models.worker.as_deref().is_some_and(|m| !m.trim().is_empty());
    if provider.is_some() && !named_model {
        bail!("with --provider, name the model with --model (see --list-models)");
    }
    if let (true, Some(cfg)) = (args.check, &provider) {
        let models = cn_core::providers::list_models(cfg).await.map_err(|e| anyhow::anyhow!("key check failed: {}", e.user_facing()))?;
        eprintln!("cnsecurity: config ok — {} model(s) at {}, worker {model}, planner {plan_model}", models.len(), cfg.provider);
        return Ok(0);
    }
    if args.check {
        match cn_core::models::learn_gateway_models(&api_base, &key).await {
            Ok(n) => eprintln!(
                "cnsecurity: config ok — {} model(s), worker {model}, planner {plan_model}, base {api_base}",
                n
            ),
            Err(e) => bail!("config/key check failed: {e}"),
        }
        return Ok(0);
    }

    let workdir = args
        .workdir
        .clone()
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    std::fs::create_dir_all(&workdir)
        .with_context(|| format!("create workdir {}", workdir.display()))?;
    let store = MissionStore::new(&workdir);

    // Resolve the objective first: --resume takes it (and the pack/inputs) from
    // the durable state, so a restart never silently starts a different mission.
    let prior = store
        .load()
        .map_err(|e| anyhow::anyhow!(e))?;
    if (args.approve || args.retry) && !args.resume {
        bail!("--approve and --retry go with --resume");
    }
    let (objective, inputs, pack_name, resume_id) = if args.resume {
        let state = prior.ok_or_else(|| anyhow::anyhow!(
            "no mission state in {} (run without --resume to start one)", workdir.display()
        ))?;
        if args.approve {
            store.approve_plan().map_err(|e| anyhow::anyhow!(e))?;
        }
        if args.retry {
            let n = store.reopen().map_err(|e| anyhow::anyhow!(e))?;
            eprintln!("cnsecurity: {n} uncompleted task(s) reopened");
        }
        (state.objective, state.inputs, state.pack, Some(state.id))
    } else {
        if prior.is_some() {
            bail!(
                "{} already holds a mission; use --resume or a new --workdir",
                workdir.display()
            );
        }
        let objective = read_objective(&args)?
            .ok_or_else(|| anyhow::anyhow!("--objective or --objective-file is required"))?;
        if objective.trim().is_empty() {
            bail!("objective is empty");
        }
        let pack = args.pack.clone().unwrap_or_else(|| "generalist".into());
        let mut inputs = Vec::new();
        if let Some(target) = &args.target {
            inputs.push(format!("target={target}"));
        }
        if let Some(scope) = &args.scope {
            inputs.push(format!("scope={scope}"));
        }
        inputs.extend(args.inputs.clone());
        (objective, inputs, pack, None)
    };

    // Hospitals, schools and government sites need CyberNeurova's approval
    // (the tool guard checks every call too; this refuses before starting).
    let site_approvals = approvals::accepted(&args.approval_codes)?;
    approvals::check_inputs(&inputs, &site_approvals)?;
    let (profile, security) = resolve_pack_with(&pack_name, &site_approvals)?;
    let pack_id = profile.pack();
    let mut limits = MissionLimits::default();
    if let Some(n) = args.max_tasks.or(file.engine.max_tasks) {
        limits.max_tasks = n;
    }
    if let Some(n) = args.max_parallel.or(file.engine.max_parallel) {
        limits.max_parallel = n;
    }
    if let Some(n) = args.max_steps.or(file.engine.max_steps) {
        limits.max_steps = n;
    }
    limits.require_verified = args.require_verified;
    limits.allow_command_checks = args.allow_command_checks;

    // No default time limit: a mission runs until its objective is met. A
    // limit the user sets pauses the run, and --resume continues it.
    let budget_secs = args.time_budget_secs.or(file.engine.time_budget_secs).filter(|s| *s > 0);
    let budget = budget_secs.map(Duration::from_secs);

    let run_mode = match args.mode.as_deref() {
        None => RunMode::Auto,
        Some(name) => RunMode::parse(name)
            .ok_or_else(|| anyhow::anyhow!("unknown --mode {name:?} (plan, ask, manual-edit, auto, bypass)"))?,
    };
    let interactive = std::io::IsTerminal::is_terminal(&std::io::stdin());
    if matches!(run_mode, RunMode::Ask | RunMode::ManualEdit) && !interactive {
        bail!(
            "--mode {} asks for approval in the terminal, and this is not one. Use --mode auto, or run it interactively.",
            run_mode.as_str()
        );
    }
    // Ctrl-C asks the mission to stop where it can be resumed.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let stop = stop.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                stop.store(true, std::sync::atomic::Ordering::SeqCst);
                eprintln!("\ncnsecurity: stopping; the mission is saved and --resume continues it (Ctrl-C again to quit now)");
                if tokio::signal::ctrl_c().await.is_ok() {
                    std::process::exit(130);
                }
            }
        });
    }

    let mut spec = MissionSpec::new(&objective, &workdir)
        .with_pack(pack_id.clone())
        .with_inputs(inputs)
        .with_limits(limits)
        .with_cancel(stop.clone())
        // Plan mode: make the plan and wait. `--resume --approve` starts the work.
        .with_plan_approval(run_mode == RunMode::Plan);
    if let Some(b) = budget {
        spec = spec.with_time_budget(b);
    }
    if let Some(id) = resume_id {
        spec = spec.with_id(id);
    }

    let (plan_completer, work_completer, plan_model, model): (Arc<dyn cn_core::tools::Completer>, Arc<dyn cn_core::tools::Completer>, String, String) =
        if let Some(cfg) = &provider {
            // The provider's own list sizes each model's window; the engine is
            // given the model KEY (`provider:model`) so both agree on it.
            if let Err(e) = cn_core::providers::list_models(cfg).await {
                eprintln!("cnsecurity: warning: could not list {} models: {}", cfg.provider, e.user_facing());
            }
            let plan_key = cn_core::providers::model_key(&cfg.provider, &plan_model);
            let work_key = cn_core::providers::model_key(&cfg.provider, &model);
            if let Some(n) = args.max_output_tokens.or(file.engine.max_output_tokens) {
                for k in [&plan_key, &work_key] {
                    cn_core::models::record_model_spec(k, cn_core::models::LearnedModelSpec { max_output_tokens: Some(n as usize), ..Default::default() });
                }
            }
            let plan = cn_core::providers::completer(cfg, &plan_model).map_err(|e| anyhow::anyhow!("{e}"))?;
            let work = cn_core::providers::completer(cfg, &model).map_err(|e| anyhow::anyhow!("{e}"))?;
            eprintln!("cnsecurity: models from {} (worker {model}, planner {plan_model})", cfg.provider);
            (plan, work, plan_key, work_key)
        } else {
            // Model metadata: the gateway's own /v1/models, so compaction uses the real
            // 256K window instead of the 20K fallback.
            if let Err(e) = cn_core::models::learn_gateway_models(&api_base, &key).await {
                eprintln!("cnsecurity: warning: {e}");
            }
            let completions_url = format!("{}/v1/chat/completions", api_base.trim_end_matches('/'));
            let client = Arc::new(
                ChatCompletionsClient::with_completions_url(completions_url)
                    .context("build gateway client")?,
            );
            let max_tokens = args.max_output_tokens.or(file.engine.max_output_tokens).unwrap_or(4096);
            let plan: Arc<dyn cn_core::tools::Completer> = Arc::new(
                ApiKeyCompleter::new(client.clone(), plan_model.clone(), key.clone()).with_max_tokens(max_tokens),
            );
            let work: Arc<dyn cn_core::tools::Completer> = Arc::new(
                ApiKeyCompleter::new(client.clone(), model.clone(), key.clone()).with_max_tokens(max_tokens),
            );
            (plan, work, plan_model.clone(), model.clone())
        };

    let plan_base = HeadlessConfig::new(&plan_model, ChatSurface::Chat)
        .with_extra_tools(cn_security::assets::recording(cn_capabilities::tools()))
        .with_mode(ToolMode::ChatOnly)
        .with_completer(plan_completer)
        .with_work_alone(true)
        .with_cancel(stop.clone())
        .without_process_cwd();
    let mut work_base = HeadlessConfig::new(&model, ChatSurface::Code)
        .with_extra_tools(cn_security::assets::recording(cn_capabilities::tools()))
        .with_mode(ToolMode::FullAgent)
        .with_completer(work_completer)
        .with_work_alone(true)
        .with_cancel(stop.clone())
        .without_process_cwd()
        .with_subcall_concurrency(2)
        .with_run_mode(run_mode);
    // Someone is at the terminal: they answer the asks. With nobody there,
    // `auto` refuses what it would have asked about (destructive actions).
    if interactive && run_mode != RunMode::Bypass {
        work_base = work_base.with_permission_handler(terminal_approver());
    }
    // Persistent: tools installed by one mission are available to the next
    // mission in the same workdir. With it, the `Browser` tool gets a browser
    // inside it; without a sandbox there is no browser (pages never render on
    // this machine outside the sandbox).
    let use_sandbox = args.sandbox.or(file.engine.sandbox).unwrap_or(security);
    let user_sandbox = use_sandbox.then(|| UserSandbox::new(workdir.clone()));
    if let Some(sandbox) = &user_sandbox {
        let container = Arc::new(sandbox.clone()) as Arc<dyn cn_core::sandbox::docker::ContainerShell>;
        if let Some(browser) = cn_core::sandbox::browser::sandbox_browser_handler(container) {
            work_base = work_base.with_browser(browser);
        }
    }
    let agent = SplitAgent {
        plan: HeadlessAgent::new(plan_base),
        work: HeadlessAgent::new(work_base),
    };

    let quiet = args.quiet;
    let mut on_event = |event: MissionEvent| {
        if quiet {
            return;
        }
        match event {
            MissionEvent::Phase(phase) => eprintln!("[phase] {phase:?}"),
            MissionEvent::TaskStarted { id, title, depth } => {
                eprintln!("[task {depth}] {id} {title}")
            }
            MissionEvent::TaskFinished { id, ok } => {
                eprintln!("[task] {id} {}", if ok { "done" } else { "failed" })
            }
            MissionEvent::Goal { title, index, total, .. } => {
                eprintln!("[goal {index}/{total}] {title}")
            }
            MissionEvent::Diagnosis { id, cause, action } => {
                eprintln!("[recover] {id}: {cause} -> {action}")
            }
            MissionEvent::Paused { detail, .. } => eprintln!("[paused] {detail}"),
            MissionEvent::Notice(message) => eprintln!("[note] {message}"),
        }
    };

    let outcome = if let Some(sandbox) = user_sandbox {
        sandbox.ensure().await.with_context(|| {
            "start the persistent sandbox (build it with: docker build -t cn-sec-sandbox:v1 -f sandbox/Dockerfile sandbox)"
        })?;
        let mut container = Arc::new(sandbox.clone())
            as Arc<dyn cn_core::sandbox::docker::ContainerShell>;
        // Programs' HTTP(S) traffic: recorded and paced per host
        // (`cn_core::sandbox::recording`); an image without the proxy runs as before.
        let rps = args.requests_per_second.or(file.engine.requests_per_second).unwrap_or(10.0);
        let traffic = cn_core::browser_net::NetLog::new();
        let mut _proxy = None;
        if let Some(name) = container.docker_name() {
            if let Some(proxy) = cn_core::sandbox::recording::RecordingProxy::for_container(&name, rps).await {
                _proxy = Some(proxy.clone());
                container = Arc::new(cn_core::sandbox::recording::RecordingShell::new(container, proxy, "mission", None, traffic.clone()));
            }
        }
        let outcome = with_container(
            container,
            run_mission(spec, profile.as_ref(), &agent, &store, &mut on_event),
        )
        .await;
        sandbox.fix_permissions().await;
        if !traffic.is_empty() {
            let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let file = workdir.join(format!("traffic-{secs}.har"));
            match std::fs::write(&file, serde_json::to_vec(&traffic.har_now()).unwrap_or_default()) {
                Ok(()) => eprintln!("cnsecurity: tools' traffic saved to {}", file.display()),
                Err(e) => eprintln!("cnsecurity: couldn't save the tools' traffic: {e}"),
            }
        }
        outcome
    } else {
        run_mission(spec, profile.as_ref(), &agent, &store, &mut on_event).await
    };

    let goals = outcome.state.tasks.iter().filter(|t| t.parent.is_none()).count();
    let report = outcome
        .report_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "(none)".into());
    if let Some(stop) = &outcome.stop {
        // Not a failure: everything is saved and the mission continues later.
        eprintln!("cnsecurity: paused — {}", stop.detail);
        if stop.reason == StopReason::AwaitingApproval {
            print_plan(&outcome.state);
            eprintln!(
                "cnsecurity: to start the work: cnsecurity mission --resume --approve --workdir {}",
                workdir.display()
            );
        } else {
            eprintln!("cnsecurity: to continue: cnsecurity mission --resume --workdir {}", workdir.display());
        }
        return Ok(3);
    }
    eprintln!(
        "cnsecurity: {} — {goals} goal(s), {} task(s), report {report}",
        if outcome.state.phase == Phase::Done { "done" } else { "not completed" },
        outcome.state.tasks.len(),
    );
    if let Some(error) = &outcome.error {
        eprintln!("cnsecurity: {error}");
        for task in outcome.state.tasks.iter().filter(|t| t.status == cn_core::mission::TaskStatus::Failed) {
            if let Some(why) = &task.error {
                let why: String = why.chars().take(300).collect();
                eprintln!("  - {}: {why}", task.title);
            }
        }
        eprintln!(
            "cnsecurity: to try those again: cnsecurity mission --resume --retry --workdir {}",
            workdir.display()
        );
        return Ok(1);
    }
    Ok(0)
}

/// The plan, as the user has to judge it: each goal and how to tell it is met.
fn print_plan(state: &MissionState) {
    for (n, goal) in state.tasks.iter().filter(|t| t.parent.is_none()).enumerate() {
        eprintln!("  {}. {}", n + 1, goal.title);
        if !goal.outcome.trim().is_empty() {
            eprintln!("     done when: {}", goal.outcome.trim());
        }
    }
}

/// Asks at the terminal, one question at a time (tasks may run in parallel).
fn terminal_approver() -> PermissionHandler {
    let one_at_a_time = Arc::new(std::sync::Mutex::new(()));
    Arc::new(move |tool: &str, summary: &str| {
        let _turn = one_at_a_time.lock().unwrap_or_else(|e| e.into_inner());
        eprint!("\n[approve] {tool}: {summary}\n  allow? [y]es / [a]lways for this tool / [n]o: ");
        let mut line = String::new();
        match std::io::stdin().read_line(&mut line) {
            // Nobody answered (input closed): that is a no.
            Ok(0) | Err(_) => PermissionDecision::Deny,
            Ok(_) => parse_answer(&line),
        }
    })
}

fn parse_answer(line: &str) -> PermissionDecision {
    match line.trim().to_lowercase().as_str() {
        "y" | "yes" => PermissionDecision::Allow,
        "a" | "always" => PermissionDecision::AllowAlways,
        _ => PermissionDecision::Deny,
    }
}

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio runtime");
    let code = rt.block_on(run());
    // An update was installed: close every connection, then be the new version.
    if let Some(exe) = cn_web::updater::restart_into() {
        rt.shutdown_timeout(Duration::from_secs(3));
        std::process::exit(cn_web::updater::relaunch(&exe));
    }
    std::process::exit(code);
}

/// `cnsecurity update [--check]`.
async fn update(args: &[String]) -> Result<i32> {
    identity::set_identity(cn_security::identity());
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let only_check = match args {
        [] => false,
        [a] if a == "--check" => true,
        _ => bail!("usage: cnsecurity update [--check]"),
    };
    cn_web::updater::cli(only_check).await.map_err(anyhow::Error::msg)
}

async fn run() -> i32 {
    let mut argv: Vec<String> = std::env::args().skip(1).collect();
    let code = match argv.first().map(String::as_str) {
        Some("serve") => {
            argv.remove(0);
            serve(&argv).await
        }
        #[cfg(feature = "cloud")]
        Some("lite") => {
            argv.remove(0);
            lite(&argv).await
        }
        Some("mission") => {
            argv.remove(0);
            mission_command(argv).await
        }
        Some("update") => {
            argv.remove(0);
            update(&argv).await
        }
        Some("--version" | "-V" | "version") => {
            println!("cnsecurity {}", cn_web::updater::VERSION);
            Ok(0)
        }
        Some("doctor") => {
            argv.remove(0);
            doctor(&argv).await
        }
        Some("approvals") => {
            argv.remove(0);
            approvals::run(&argv)
        }
        Some("bench") => {
            argv.remove(0);
            bench::run(&argv).await
        }
        Some(cmd @ ("chat" | "projects" | "sessions" | "status" | "brief" | "findings" | "report" | "keys" | "models" | "login" | "logout" | "whoami")) => {
            let cmd = cmd.to_string();
            argv.remove(0);
            terminal(&cmd, &argv).await
        }
        // In a terminal, `cnsecurity` alone opens the interactive app.
        None if std::io::IsTerminal::is_terminal(&std::io::stdin()) => terminal("chat", &[]).await,
        None => {
            print!("{}", launcher_usage());
            Ok(0)
        }
        Some("-h") | Some("--help") => {
            print!("{}", launcher_usage());
            eprintln!("Mission options: cnsecurity mission --help");
            Ok(0)
        }
        // Backwards-compatible flag form: cnsecurity --objective ...
        _ => mission_command(argv).await,
    };
    let code = match code {
        Ok(code) => code,
        Err(e) => {
            eprintln!("cnsecurity: {e:#}");
            2
        }
    };
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packs_map_to_modes_and_domains() {
        let (p, security) = resolve_pack("security:offensive:web").unwrap();
        assert!(security);
        assert_eq!(p.pack(), "security:offensive:web");
        let (p, _) = resolve_pack("research-code").unwrap();
        assert_eq!(p.pack(), "security:research:code");
        let (p, security) = resolve_pack("web-pentest").unwrap();
        assert!(security);
        assert_eq!(p.pack(), "security:offensive:web");
        let (p, _) = resolve_pack("reverse-engineering").unwrap();
        assert_eq!(p.pack(), "security:offensive:code");
        let (p, _) = resolve_pack("code-analysis").unwrap();
        assert_eq!(p.pack(), "security:research:code");
        let (p, security) = resolve_pack("generalist").unwrap();
        assert!(!security);
        assert_eq!(p.pack(), "generalist");
        assert!(resolve_pack("nope").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_private_config_key_is_used_and_a_shared_one_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.local.toml");
        std::fs::write(&path, "[api]\nkey = \"sk-private\"\n").unwrap();

        let cfg: CliFile = toml::from_str("[api]\nkey = \"sk-private\"\nkey_env = \"CN_TEST_MISSING_KEY\"").unwrap();
        let args = Args::default();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            resolve_api_key(&args, &cfg, Some(&path)).unwrap(),
            "sk-private"
        );

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = resolve_api_key(&args, &cfg, Some(&path)).unwrap_err();
        assert!(err.to_string().contains("group/world"), "{err}");
    }

    #[test]
    fn config_is_layered_from_the_given_folders_only() {
        let bin = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        std::fs::write(bin.path().join("config.toml"), "[api]\nbase = \"https://one.example\"\n[models]\nworker = \"w1\"\n").unwrap();
        std::fs::write(home.path().join("config.local.toml"), "[api]\nkey_file = \"key.txt\"\n[models]\nworker = \"w2\"\n").unwrap();
        let dirs = [bin.path().to_path_buf(), home.path().to_path_buf()];

        let (cfg, key_source) = load_cli_files_from(&dirs).unwrap();
        assert_eq!(cfg.api.base.as_deref(), Some("https://one.example"));
        assert_eq!(cfg.models.worker.as_deref(), Some("w2"), "the local file wins");
        assert_eq!(key_source, Some(home.path().join("config.local.toml")));

        // Nothing in those folders: nothing is loaded, wherever we are run from.
        let (cfg, key_source) = load_cli_files_from(&[tempfile::tempdir().unwrap().path().to_path_buf()]).unwrap();
        assert!(cfg.api.base.is_none() && cfg.api.key_env.is_none() && key_source.is_none());
    }

    #[test]
    fn the_api_base_must_be_https_unless_it_is_this_machine() {
        check_api_base("https://openroute.cyberneurova.com").unwrap();
        check_api_base("http://localhost:8080").unwrap();
        check_api_base("http://127.0.0.1:8080/").unwrap();
        check_api_base("http://[::1]:8080").unwrap();
        for bad in ["http://gateway.example.com", "http://localhost.example.com", "ftp://x", "not a url", "http://127.0.0.1.example.com"] {
            assert!(check_api_base(bad).is_err(), "{bad} was accepted");
        }
    }

    #[test]
    fn only_a_clear_yes_approves() {
        assert_eq!(parse_answer("y\n"), PermissionDecision::Allow);
        assert_eq!(parse_answer(" YES "), PermissionDecision::Allow);
        assert_eq!(parse_answer("a"), PermissionDecision::AllowAlways);
        for no in ["", "\n", "n", "no", "maybe", "yy"] {
            assert_eq!(parse_answer(no), PermissionDecision::Deny, "{no:?}");
        }
    }

    #[test]
    fn the_mode_flags_parse() {
        let a = parse_args_from(
            ["--resume", "--approve", "--retry", "--mode", "manual-edit"].into_iter().map(String::from),
        )
        .unwrap();
        assert!(a.resume && a.approve && a.retry);
        assert_eq!(a.mode.as_deref().and_then(RunMode::parse), Some(RunMode::ManualEdit));
        assert_eq!(RunMode::parse("Plan"), Some(RunMode::Plan));
        assert_eq!(RunMode::parse("nope"), None);
    }

    #[test]
    fn serve_is_loopback_only_and_parses_flags() {
        let (addr, open) = parse_serve_args(&[]).unwrap();
        assert_eq!(addr.to_string(), "127.0.0.1:7700");
        assert!(open);
        let (addr, open) = parse_serve_args(&["--bind".into(), "127.0.0.1:9".into(), "--no-open".into()]).unwrap();
        assert_eq!(addr.port(), 9);
        assert!(!open);
        let err = parse_serve_args(&["--bind".into(), "0.0.0.0:7700".into()]).unwrap_err();
        assert!(err.to_string().contains("local-only"), "{err}");
    }

    #[test]
    fn args_parse_and_reject_unknowns() {
        let a = parse_args_from(
            ["--objective", "fix it", "--pack", "research-code", "--sandbox"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(a.objective.as_deref(), Some("fix it"));
        assert_eq!(a.pack.as_deref(), Some("research-code"));
        assert_eq!(a.sandbox, Some(true));
        let a = parse_args_from(
            ["--objective", "x", "--target", "example.com", "--scope", "only example.com"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(a.target.as_deref(), Some("example.com"));
        assert_eq!(a.scope.as_deref(), Some("only example.com"));

        let err = parse_args_from(["--nope"].into_iter().map(String::from)).unwrap_err();
        assert!(err.to_string().contains("unknown option"), "{err}");
    }
}
