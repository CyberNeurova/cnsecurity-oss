# The run's browser, in a container of its own beside the run's sandbox
# (crates/cn_core/src/sandbox/browser_box.rs).
#
# chrome-headless-shell: Chromium's headless-only build. The same engine and
# DevTools protocol as Chrome, without the UI code, so the image is a fraction
# of the sandbox's (which carries the whole toolbox). Debian ships it and keeps
# it patched; rebuilding the image picks up browser security fixes.
#
# No tools, no shell utilities beyond the base, no mounts: it only renders
# pages. The host drives it over DevTools through `docker exec … socat`, on
# the container's loopback; no port is published.
FROM debian:trixie-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      chromium-headless-shell socat ca-certificates \
      fonts-liberation fonts-noto-core fonts-noto-color-emoji \
 && rm -rf /var/lib/apt/lists/* /usr/share/doc /usr/share/man \
 && useradd --create-home --uid 1000 browser

USER browser
WORKDIR /home/browser
CMD ["sleep", "infinity"]
