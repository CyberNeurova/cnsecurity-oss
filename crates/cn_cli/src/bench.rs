//! `cnsecurity bench`: run missions against a target whose vulnerabilities are
//! known and score them (`cn_security::bench`, `bench/*.toml`).
//!
//! ```text
//! cnsecurity bench --suite bench/juice-shop.toml --runs 3 --time-budget-secs 1800 \
//!     [--judge-model <id>] [--url http://…] [--keep] [--out bench-results] [mission options]
//! ```
//!
//! Without `--url` it starts the suite's image in Docker (on the default
//! network, so the sandbox reaches it by its address) and removes it after.
//! Any other option goes to each mission (`--model`, `--config`, …).

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use cn_security::bench::{self, Score, Suite};
use cn_security::findings::Finding;

pub fn usage() -> &'static str {
    "\
cnsecurity bench — score missions against a target with known vulnerabilities

  cnsecurity bench --suite <file.toml> [options] [mission options]

  --suite <file>          bench/juice-shop.toml or bench/dvwa.toml
  --runs <n>              Missions to run (default 1); recall is pooled across them
  --url <url>             Use a target already running (skips Docker)
  --keep                  Leave the target container running afterwards
  --judge-model <id>      A model (not the one under test) that matches findings
                          the rules missed, with yes/no questions
  --out <dir>             Where results go (default ./bench-results)

Every other option goes to each mission (--model, --config, --time-budget-secs,
--provider, …). Missions run in the sandbox with --mode auto.
"
}

struct BenchArgs {
    suite: PathBuf,
    runs: usize,
    url: Option<String>,
    keep: bool,
    judge_model: Option<String>,
    out: PathBuf,
    mission: Vec<String>,
}

fn parse(argv: &[String]) -> Result<Option<BenchArgs>> {
    let mut a = BenchArgs { suite: PathBuf::new(), runs: 1, url: None, keep: false, judge_model: None, out: PathBuf::from("bench-results"), mission: Vec::new() };
    let mut it = argv.iter();
    while let Some(arg) = it.next() {
        let mut value = |name: &str| it.next().cloned().with_context(|| format!("{name} needs a value"));
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--suite" => a.suite = PathBuf::from(value("--suite")?),
            "--runs" => a.runs = value("--runs")?.parse().context("--runs must be a number")?,
            "--url" => a.url = Some(value("--url")?),
            "--keep" => a.keep = true,
            "--judge-model" => a.judge_model = Some(value("--judge-model")?),
            "--out" => a.out = PathBuf::from(value("--out")?),
            other => {
                a.mission.push(other.to_string());
                // Mission options that take a value: keep the value with them.
                if !matches!(other, "--sandbox" | "--no-sandbox" | "--require-verified" | "--allow-command-checks" | "--quiet" | "--no-network")
                    && other.starts_with("--")
                {
                    if let Some(v) = it.next() {
                        a.mission.push(v.clone());
                    }
                }
            }
        }
    }
    if a.suite.as_os_str().is_empty() {
        bail!("--suite is required\n{}", usage());
    }
    if a.runs == 0 || a.runs > 20 {
        bail!("--runs must be between 1 and 20");
    }
    for reserved in ["--objective", "--objective-file", "--target", "--scope", "--workdir", "--pack", "--mode", "--resume"] {
        if a.mission.iter().any(|m| m == reserved) {
            bail!("{reserved} is set by the benchmark");
        }
    }
    Ok(Some(a))
}

async fn docker(args: &[&str]) -> Result<String> {
    let out = tokio::process::Command::new("docker").args(args).output().await.context("run docker")?;
    if !out.status.success() {
        bail!("docker {}: {}", args.first().unwrap_or(&""), String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// A started target: its name, the address the sandbox uses, the one this
/// machine uses (a published loopback port).
struct Target {
    container: Option<String>,
    agent_url: String,
    host_url: String,
}

async fn start(suite: &Suite) -> Result<Target> {
    let name = format!("cn-bench-{}", suite.name.to_lowercase().chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>());
    let _ = docker(&["rm", "-f", &name]).await;
    eprintln!("bench: starting {} ({})", suite.name, suite.image);
    docker(&["run", "-d", "--rm", "--name", &name, "-p", &format!("127.0.0.1::{}", suite.port), &suite.image]).await?;
    let ip = docker(&["inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", &name]).await?;
    let published = docker(&["port", &name, &suite.port.to_string()]).await?;
    let host_port = published.lines().next().and_then(|l| l.rsplit(':').next()).context("no published port")?.to_string();
    Ok(Target {
        container: Some(name),
        agent_url: format!("http://{ip}:{}", suite.port),
        host_url: format!("http://127.0.0.1:{host_port}"),
    })
}

async fn wait_healthy(http: &reqwest::Client, base: &str, path: &str) -> Result<()> {
    let url = format!("{}{}", base.trim_end_matches('/'), path);
    for _ in 0..90 {
        if http.get(&url).send().await.is_ok_and(|r| r.status().as_u16() < 500) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    bail!("{url} didn't answer in 3 minutes")
}

fn session_cookie(r: &reqwest::Response) -> Option<String> {
    r.headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("PHPSESSID="))
        .and_then(|c| c.split(';').next())
        .map(str::to_string)
}

fn user_token(page: &str) -> Option<String> {
    let at = page.find("user_token")?;
    let rest = &page[at..];
    let v = rest.find("value=")? + "value=".len();
    let rest = rest[v..].trim_start_matches(['\'', '"']);
    Some(rest.chars().take_while(|c| c.is_ascii_hexdigit()).collect()).filter(|t: &String| !t.is_empty())
}

/// DVWA needs its database made before anything works.
async fn dvwa_setup(http: &reqwest::Client, base: &str) -> Result<()> {
    let page = http.get(format!("{base}/setup.php")).send().await?;
    let cookie = session_cookie(&page).context("DVWA gave no session")?;
    let body = page.text().await?;
    let token = user_token(&body).context("no token on DVWA's setup page")?;
    let r = http
        .post(format!("{base}/setup.php"))
        .header(reqwest::header::COOKIE, &cookie)
        .form(&[("create_db", "Create / Reset Database"), ("user_token", token.as_str())])
        .send()
        .await?;
    if !r.status().is_success() {
        bail!("DVWA setup answered {}", r.status());
    }
    eprintln!("bench: DVWA database created");
    Ok(())
}

fn read_findings(workdir: &Path) -> Vec<Finding> {
    std::fs::read_to_string(cn_security::output::findings_in(&workdir))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

async fn judge_completer(mission: &[String], model: &str) -> Result<std::sync::Arc<dyn cn_core::tools::Completer>> {
    let args = super::parse_args_from(mission.iter().cloned())?;
    let (file, key_source) = super::load_cli_file(args.config.as_deref())?;
    let key = super::resolve_api_key(&args, &file, key_source.as_deref())?;
    let base = super::resolve_api_base(&args, &file)?;
    let client = std::sync::Arc::new(cn_core::auth::inference::ChatCompletionsClient::with_completions_url(format!(
        "{}/v1/chat/completions",
        base.trim_end_matches('/')
    ))?);
    Ok(std::sync::Arc::new(cn_core::tools::completer::ApiKeyCompleter::new(client, model.to_string(), key)))
}

pub async fn run(argv: &[String]) -> Result<i32> {
    // TLS for this command's own requests (the missions install it too).
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    cn_core::identity::set_identity(cn_security::identity());
    cn_security::use_release_sandbox_image();
    let Some(a) = parse(argv)? else {
        print!("{}", usage());
        return Ok(0);
    };
    let suite = Suite::parse(&std::fs::read_to_string(&a.suite).with_context(|| a.suite.display().to_string())?)
        .map_err(anyhow::Error::msg)?;
    let judge = match &a.judge_model {
        Some(m) => Some(judge_completer(&a.mission, m).await?),
        None => None,
    };
    let http = reqwest::Client::builder().timeout(Duration::from_secs(20)).build()?;
    let target = match &a.url {
        Some(u) => Target { container: None, agent_url: u.clone(), host_url: u.clone() },
        None => start(&suite).await?,
    };
    let result = async {
        wait_healthy(&http, &target.host_url, &suite.health).await?;
        if suite.setup.as_deref() == Some("dvwa") {
            dvwa_setup(&http, &target.host_url).await?;
        }
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let slug: String = suite.name.to_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
        let dir = std::path::absolute(a.out.join(format!("{slug}-{stamp}")))?;
        std::fs::create_dir_all(&dir)?;
        let mut scores: Vec<Score> = Vec::new();
        for r in 1..=a.runs {
            let workdir = dir.join(format!("run-{r}"));
            std::fs::create_dir_all(&workdir)?;
            eprintln!("bench: run {r} of {} against {}", a.runs, target.agent_url);
            let mut argv: Vec<String> = vec![
                "--objective".into(),
                suite.objective_for(&target.agent_url),
                "--pack".into(),
                "offensive-web".into(),
                "--target".into(),
                target.agent_url.clone(),
                "--scope".into(),
                format!("only {} (a local test instance started for this benchmark)", target.agent_url),
                "--workdir".into(),
                workdir.display().to_string(),
                "--mode".into(),
                "auto".into(),
                "--sandbox".into(),
            ];
            argv.extend(a.mission.iter().cloned());
            if !argv.iter().any(|x| x == "--quiet") {
                argv.push("--quiet".into());
            }
            let code = Box::pin(super::mission_command(argv)).await?;
            let findings = read_findings(&workdir);
            let mut s = bench::score(&suite, &findings);
            if let Some(j) = &judge {
                if let Err(e) = bench::judge(&suite, &findings, &mut s, j.as_ref()).await {
                    eprintln!("bench: judge failed on run {r}: {e}");
                }
            }
            eprintln!(
                "bench: run {r}: {} of {} known found, {} findings ({} matched), mission exit {code}",
                s.found.len(),
                s.total,
                s.findings,
                s.matched_findings
            );
            scores.push(s);
        }
        let model = a.mission.windows(2).find(|w| w[0] == "--model").map(|w| w[1].clone()).unwrap_or_else(|| "default".into());
        let report = bench::report(&suite, &model, &scores);
        std::fs::write(dir.join("report.md"), &report)?;
        std::fs::write(
            dir.join("scores.json"),
            serde_json::to_vec_pretty(&serde_json::json!({ "suite": suite.name, "model": model, "judge": a.judge_model, "runs": scores }))?,
        )?;
        println!("{report}");
        eprintln!("bench: results in {}", dir.display());
        anyhow::Ok(0)
    }
    .await;
    if let (Some(name), false) = (&target.container, a.keep) {
        let _ = docker(&["rm", "-f", name]).await;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn bench_options_and_mission_options_are_told_apart() {
        let a = parse(&s(&["--suite", "bench/dvwa.toml", "--runs", "3", "--model", "glm5.3", "--time-budget-secs", "900", "--quiet", "--judge-model", "j"]))
            .unwrap()
            .unwrap();
        assert_eq!(a.runs, 3);
        assert_eq!(a.judge_model.as_deref(), Some("j"));
        assert_eq!(a.mission, s(&["--model", "glm5.3", "--time-budget-secs", "900", "--quiet"]));
        assert!(parse(&s(&["--suite", "x", "--target", "y"])).is_err(), "the target is the benchmark's");
        assert!(parse(&s(&["--runs", "2"])).is_err(), "a suite is required");
    }

    #[test]
    fn dvwa_tokens_and_cookies_are_read() {
        assert_eq!(user_token("<input type='hidden' name='user_token' value='0a1B2c' />").as_deref(), Some("0a1B2c"));
        assert_eq!(user_token("no token here"), None);
    }
}
