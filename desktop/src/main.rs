//! The CN Security desktop app. The engine and the page are the ones
//! `cnsecurity serve` runs, inside this process, on a loopback port only this
//! app's window (and the CLI) can use. The page is remote content to the window:
//! it gets no native commands at all.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::webview::NewWindowResponse;
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder, WindowEvent};
use url::Url;

#[cfg(target_os = "macos")]
use tauri::RunEvent;

const WINDOW: &str = "main";
/// The CLI's own port first, so both show the same app.
const PORT: u16 = 7700;

/// The person chose Quit: the window no longer hides.
static QUITTING: AtomicBool = AtomicBool::new(false);
/// The engine is another program's (`cnsecurity serve`): its runs don't end with this app.
static SHARED: AtomicBool = AtomicBool::new(false);

async fn get(addr: SocketAddr, path: &str) -> Option<serde_json::Value> {
    let client = reqwest::Client::builder().timeout(Duration::from_secs(3)).build().ok()?;
    let r = client
        .get(format!("http://{addr}{path}"))
        .header(cn_web::local_key::HEADER, cn_web::local_key::key())
        .send()
        .await
        .ok()?;
    r.json().await.ok()
}

/// Whether CN Security already answers there, with this computer's key.
async fn serving(addr: SocketAddr) -> bool {
    get(addr, "/v1/me").await.is_some_and(|v| v["local"].as_bool() == Some(true))
}

/// Runs going in this app's engine.
async fn working(addr: SocketAddr) -> bool {
    get(addr, "/v1/jobs").await.is_some_and(|v| {
        v["jobs"].as_array().is_some_and(|j| j.iter().any(|x| matches!(x["status"].as_str(), Some("running" | "pending"))))
    })
}

/// [`PORT`], or a free one when something else has it.
fn pick_port() -> u16 {
    let free = |p: u16| std::net::TcpListener::bind(("127.0.0.1", p)).ok().and_then(|l| l.local_addr().ok()).map(|a| a.port());
    free(PORT).or_else(|| free(0)).unwrap_or(PORT)
}

/// Only web and mail links leave the app.
fn open_outside(url: &Url) {
    if matches!(url.scheme(), "https" | "http" | "mailto") {
        let _ = open::that_detached(url.as_str());
    }
}

fn is_ours(url: &Url, addr: SocketAddr) -> bool {
    url.scheme() == "http" && url.host_str() == Some("127.0.0.1") && url.port() == Some(addr.port())
}

fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window(WINDOW) {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

fn quit(app: &AppHandle) {
    QUITTING.store(true, Ordering::SeqCst);
    app.exit(0);
}

fn window(app: &AppHandle, addr: SocketAddr) -> tauri::Result<()> {
    let start: Url = cn_web::local_key::open_url(&format!("http://{addr}")).parse().expect("a loopback address");
    let handle = app.clone();
    WebviewWindowBuilder::new(app, WINDOW, WebviewUrl::External(start))
        .title("CN Security")
        .inner_size(1280.0, 840.0)
        .min_inner_size(380.0, 540.0)
        .center()
        // Dropped files go to the page, which takes attachments.
        .disable_drag_drop_handler()
        // Another site (an account's sign-in page, a link) opens in the person's
        // own browser: the window only ever shows the app.
        .on_navigation(move |url| {
            if is_ours(url, addr) || url.as_str() == "about:blank" || url.scheme() == "blob" {
                return true;
            }
            open_outside(url);
            false
        })
        .on_new_window(move |url, _| {
            if is_ours(&url, addr) {
                if let Some(w) = handle.get_webview_window(WINDOW) {
                    let _ = w.navigate(url);
                }
            } else {
                open_outside(&url);
            }
            NewWindowResponse::Deny
        })
        .build()?;
    Ok(())
}

fn tray(app: &AppHandle) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Open CN Security", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let mut b = TrayIconBuilder::new()
        .tooltip("CN Security")
        .menu(&Menu::with_items(app, &[&open, &quit_item])?)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, e| match e.id().as_ref() {
            "open" => show(app),
            "quit" => quit(app),
            _ => {}
        })
        .on_tray_icon_event(|tray, e| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                show(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        b = b.icon(icon.clone());
    }
    b.build(app)?;
    Ok(())
}

/// A page saying why the app couldn't start, in place of an empty window.
fn failed(app: &AppHandle, why: &str) {
    let text: String = why.chars().take(600).map(|c| if "<>&\"#%".contains(c) { ' ' } else { c }).collect();
    let page = format!("data:text/html,<title>CN Security</title><body style='font:16px system-ui;padding:3rem'><h1>CN Security couldn't start</h1><p>{text}</p>");
    if let Ok(url) = page.parse() {
        let _ = WebviewWindowBuilder::new(app, "failed", WebviewUrl::External(url)).title("CN Security").inner_size(640.0, 360.0).build();
    }
}

/// The engine, for as long as the app runs. Returns where it listens.
async fn start_engine(app: AppHandle) -> Result<SocketAddr, String> {
    let usual = SocketAddr::from(([127, 0, 0, 1], PORT));
    if serving(usual).await {
        SHARED.store(true, Ordering::SeqCst);
        return Ok(usual);
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], pick_port()));
    let (dead, mut died) = tokio::sync::oneshot::channel::<String>();
    tauri::async_runtime::spawn(async move {
        let why = match cn_web::run_with(Some(addr), true).await {
            Ok(()) => "its engine stopped".to_string(),
            Err(e) => format!("{e:#}"),
        };
        // An update was installed: start the new version and go.
        if let Some(new) = cn_web::updater::restart_into() {
            QUITTING.store(true, Ordering::SeqCst);
            if let Err(e) = cn_web::updater::relaunch_desktop(&new) {
                failed(&app, &format!("The update is ready but didn't start: {e}"));
                return;
            }
            return app.exit(0);
        }
        log::error!("[desktop] {why}");
        let _ = dead.send(why);
        if QUITTING.load(Ordering::SeqCst) {
            app.exit(0);
        }
    });
    for _ in 0..300 {
        if serving(addr).await {
            return Ok(addr);
        }
        if let Ok(why) = died.try_recv() {
            return Err(why);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err("its engine didn't start in time".into())
}

fn main() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    // Its own releases, never the CLI's files.
    cn_web::updater::set_desktop();
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| show(app)))
        .setup(|app| {
            let handle = app.handle().clone();
            tray(&handle)?;
            tauri::async_runtime::spawn(async move {
                match start_engine(handle.clone()).await {
                    Ok(addr) => {
                        handle.manage(addr);
                        if let Err(e) = window(&handle, addr) {
                            failed(&handle, &e.to_string());
                        }
                    }
                    Err(why) => failed(&handle, &why),
                }
            });
            Ok(())
        })
        .on_window_event(|w, e| {
            let WindowEvent::CloseRequested { api, .. } = e else { return };
            if w.label() != WINDOW || QUITTING.load(Ordering::SeqCst) {
                return;
            }
            // A run keeps going with the window closed; with nothing to do, closing quits.
            api.prevent_close();
            let _ = w.hide();
            let app = w.app_handle().clone();
            let Some(addr) = app.try_state::<SocketAddr>().map(|a| *a) else { return quit(&app) };
            tauri::async_runtime::spawn(async move {
                if SHARED.load(Ordering::SeqCst) || !working(addr).await {
                    quit(&app);
                }
            });
        })
        .build(tauri::generate_context!())
        .expect("the desktop app");
    app.run(|_app, _event| {
        #[cfg(target_os = "macos")]
        if let RunEvent::Reopen { .. } = _event {
            show(_app);
        }
    });
}
