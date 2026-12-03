//! Thin binary wrapper. The server lives in the library so the `cnsecurity`
//! executable can start the same web host in local mode.
//!
//! `cn_web --selftest …` runs the sandbox isolation self-test once and exits
//! (see `cn_web::selftest_cli`).

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--selftest") {
        std::process::exit(cn_web::selftest_cli(&args[1..]).await?);
    }
    cn_web::run().await
}
