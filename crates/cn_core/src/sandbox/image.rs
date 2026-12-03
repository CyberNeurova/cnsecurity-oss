//! Where the sandbox image comes from when this computer doesn't have it.
//!
//! A release build of a host knows which image it was made with: a registry
//! reference to pull, and a revision the image carries as a label. The host
//! sets that once with [`set_source`]. Then, before a sandbox starts,
//! [`ensure`] keeps the local image as it is when its label matches, and
//! otherwise pulls the reference and tags it with the local name the sandbox
//! runs. A host that sets no source (a developer build, a server that builds
//! its own image) keeps the old behaviour: the image must be built by hand.

use std::sync::RwLock;

use anyhow::{bail, Result};
use tokio::process::Command;

/// The image a release was built with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageSource {
    /// The local name sandboxes run (e.g. the default image).
    pub local: String,
    /// The registry reference to pull it from.
    pub pull: String,
    /// The image label that holds the revision.
    pub label: String,
    /// The revision this build expects.
    pub rev: String,
}

static SOURCE: RwLock<Option<ImageSource>> = RwLock::new(None);
static PULLING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Set where the sandbox image comes from. Call once at host startup.
pub fn set_source(source: ImageSource) {
    *SOURCE.write().unwrap_or_else(|e| e.into_inner()) = Some(source);
}

/// The source set by the host, if any.
pub fn source() -> Option<ImageSource> {
    SOURCE.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// What to do with the local image.
#[derive(Debug, PartialEq, Eq)]
enum Need {
    /// It is there and current (or there is nothing to compare against).
    Nothing,
    /// It is there but from another revision: pull, and keep it if that fails.
    Update,
    /// It isn't there: pull, and fail if that fails.
    Download,
}

/// `label` is the image's revision label (`None`: no such image).
fn need(source: Option<&ImageSource>, image: &str, label: Option<&str>) -> Need {
    let Some(s) = source.filter(|s| s.local == image) else {
        return Need::Nothing;
    };
    match label.map(str::trim) {
        None => Need::Download,
        Some(l) if l == s.rev => Need::Nothing,
        Some(_) => Need::Update,
    }
}

/// The local image's revision label: `None` when there is no such image, `""`
/// when it has no label.
async fn local_label(image: &str, label: &str) -> Option<String> {
    let format = format!("{{{{ index .Config.Labels \"{label}\" }}}}");
    let out = Command::new("docker").args(["image", "inspect", "--format", &format, image]).output().await.ok()?;
    if !out.status.success() {
        return None;
    }
    let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Some(if v == "<no value>" { String::new() } else { v })
}

/// The id of a local image (`None`: no such image).
pub async fn image_id(image: &str) -> Option<String> {
    let out = Command::new("docker").args(["image", "inspect", "--format", "{{.Id}}", image]).output().await.ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string()).filter(|s| !s.is_empty())
}

/// Make sure `image` is on this computer and is the revision this build
/// expects, pulling it when the host set a source for it. Without a source,
/// or for another image, it does nothing.
pub async fn ensure(image: &str) -> Result<()> {
    let Some(src) = source().filter(|s| s.local == image) else {
        return Ok(());
    };
    let _one_at_a_time = PULLING.lock().await;
    let label = local_label(image, &src.label).await;
    let need = need(Some(&src), image, label.as_deref());
    if need == Need::Nothing {
        return Ok(());
    }
    log::info!(
        "[sandbox] downloading the sandbox image {} ({}); this can take several minutes",
        src.pull,
        if need == Need::Download { "not on this computer" } else { "a newer revision" }
    );
    let pulled = Command::new("docker").args(["pull", "--quiet", &src.pull]).output().await;
    let err = match pulled {
        Ok(out) if out.status.success() => {
            let tag = Command::new("docker").args(["tag", &src.pull, image]).output().await;
            match tag {
                Ok(t) if t.status.success() => {
                    log::info!("[sandbox] sandbox image {} is ready ({})", image, src.rev);
                    return Ok(());
                }
                Ok(t) => String::from_utf8_lossy(&t.stderr).trim().to_string(),
                Err(e) => e.to_string(),
            }
        }
        Ok(out) => String::from_utf8_lossy(&out.stderr).trim().to_string(),
        Err(e) => e.to_string(),
    };
    if need == Need::Update {
        log::warn!("[sandbox] could not download the newer sandbox image {}: {err}; keeping the one on this computer", src.pull);
        return Ok(());
    }
    bail!(
        "could not download the sandbox image {}: {err} (or build it: docker build -t {image} -f sandbox/Dockerfile sandbox)",
        src.pull
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn src() -> ImageSource {
        ImageSource { local: "box:v1".into(), pull: "registry.example/box:sha-abc".into(), label: "io.app.sandbox".into(), rev: "abc".into() }
    }

    #[test]
    fn no_source_or_another_image_needs_nothing() {
        assert_eq!(need(None, "box:v1", None), Need::Nothing);
        assert_eq!(need(Some(&src()), "other:v1", None), Need::Nothing);
    }

    /// Pulls a small public image under a throwaway local name, then removes it.
    #[tokio::test]
    #[ignore = "needs docker and the network"]
    async fn live_a_missing_image_is_pulled_and_tagged() {
        let local = "cn-image-check:v1";
        let _ = Command::new("docker").args(["image", "rm", "-f", local]).output().await;
        set_source(ImageSource { local: local.into(), pull: "busybox:1.36".into(), label: "io.app.sandbox".into(), rev: "x".into() });
        ensure(local).await.expect("pulled");
        assert!(image_id(local).await.is_some(), "tagged under the local name");
        // Another image is left alone.
        ensure("not-this-one:v1").await.expect("nothing to do");
        let _ = Command::new("docker").args(["image", "rm", "-f", local]).output().await;
    }

    #[test]
    fn a_missing_image_is_downloaded() {
        assert_eq!(need(Some(&src()), "box:v1", None), Need::Download);
    }

    #[test]
    fn an_old_or_unlabelled_image_is_updated_and_a_current_one_kept() {
        assert_eq!(need(Some(&src()), "box:v1", Some("abc")), Need::Nothing);
        assert_eq!(need(Some(&src()), "box:v1", Some("abc\n")), Need::Nothing);
        assert_eq!(need(Some(&src()), "box:v1", Some("old")), Need::Update);
        assert_eq!(need(Some(&src()), "box:v1", Some("")), Need::Update);
    }
}
