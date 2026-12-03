"""CN Security's recording proxy addon for mitmproxy (runs inside the sandbox).

The engine starts it with `docker exec -i -u 65534 <container> mitmdump -s
cn_record.py` and reads its standard output: one `CNREC {json}` line per
exchange. Commands in the sandbox reach it through HTTP(S)_PROXY, whose user
name is the run id (`http://<run>:<rps>@127.0.0.1:<port>`), so each request
lands in its own run's traffic. The password, when it is a number, is that
run's request rate per host.

It also paces: requests to one host are spaced by 1/rps seconds across every
run in this sandbox, and a 429 or 503 holds that host back for its
Retry-After (or a doubling delay, up to a minute).

In the egress gateway (`--set cn_egress=true`) it is also the boundary: a
request goes out only to a host the run's policy allows (/etc/cnsec/egress.json,
written by egress_policy.py), or with GET/HEAD to a read-only host (package
hosts). Everything else gets a 403 that says why. With no policy yet, nothing
goes out.

Written for CN Security; it shares no code with other projects.
"""

import asyncio
import base64
import ipaddress
import json
import os
import shutil
import sys
import threading
import time

from mitmproxy import ctx, http

MARK = "CNREC "
BODY_KEEP = 256 * 1024
MAX_BACKOFF = 60.0
CA_DIR = "/tmp/cn-proxy-ca"
SYSTEM_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
TEXTUAL = ("text/", "json", "xml", "javascript", "x-www-form-urlencoded", "graphql", "yaml", "csv", "html")

# A client connection's run and rate, from its proxy credentials (CONNECT for
# HTTPS; each request for plain HTTP).
_runs = {}
# host -> {"next": monotonic time the next request may go, "hold": until, "backoff": secs}
_hosts = {}
_lock = asyncio.Lock()


def _emit(obj):
    sys.stdout.write(MARK + json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _watch_stdin():
    """Exit when the engine lets go of us (its end of stdin closes)."""
    try:
        while sys.stdin.buffer.read(4096):
            pass
    finally:
        os._exit(0)


def _credentials(headers):
    raw = headers.get("Proxy-Authorization", "")
    if not raw.lower().startswith("basic "):
        return None
    try:
        user, _, pw = base64.b64decode(raw[6:].strip()).decode("utf-8", "replace").partition(":")
    except Exception:
        return None
    run = "".join(c for c in user if c.isalnum() or c in "-_")[:80]
    try:
        rps = float(pw)
    except ValueError:
        rps = None
    return (run, rps) if run else None


def _text(content, ctype):
    if not content:
        return None
    ctype = (ctype or "").lower()
    chunk = content[:BODY_KEEP]
    try:
        text = chunk.decode("utf-8")
    except UnicodeDecodeError:
        if any(t in ctype for t in TEXTUAL):
            text = chunk.decode("utf-8", "replace")
        else:
            return "[%d bytes of binary data]" % len(content)
    if len(content) > BODY_KEEP:
        text += "\n[... %d more bytes]" % (len(content) - BODY_KEEP)
    return text


def _default_rate():
    try:
        return float(ctx.options.cn_rps)
    except (TypeError, ValueError):
        return 10.0


POLICY = "/etc/cnsec/egress.json"
READ_ONLY_METHODS = ("GET", "HEAD")
_policy = {"mtime": None, "allow": [], "read_only": [], "deny": []}


def _load_policy():
    try:
        mtime = os.stat(POLICY).st_mtime
    except OSError:
        _policy.update(mtime=None, allow=[], read_only=[], deny=[])
        return
    if mtime != _policy["mtime"]:
        try:
            with open(POLICY) as f:
                data = json.load(f)
            _policy.update(mtime=mtime, allow=data.get("allow", []), read_only=data.get("read_only", []), deny=data.get("deny", []))
        except (OSError, ValueError):
            _policy.update(mtime=None, allow=[], read_only=[], deny=[])


def _covers(entries, host):
    host = host.strip("[]").lower().rstrip(".")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    for e in entries:
        try:
            net = ipaddress.ip_network(e, strict=False)
        except ValueError:
            net = None
        if net is not None:
            if ip is not None and ip.version == net.version and ip in net:
                return True
        elif ip is None and (host == e or host.endswith("." + e)):
            return True
    return False


# The run's browser reaches the gateway on its own cable (link.sh, cable 2).
BROWSER_CLIENT = "10.250.2.2"


def _refusal(host, method, client=None):
    """Why the gateway refuses this request, or None when it may go."""
    if not ctx.options.cn_egress:
        return None
    _load_policy()
    if _covers(_policy["deny"], host):
        return "%s is out of this engagement's scope" % host
    if _covers(_policy["allow"], host):
        return None
    # A page's scripts, styles, fonts and sign-in redirects come from other
    # hosts: the browser may load them, never send to them.
    if client == BROWSER_CLIENT:
        if method is None or method.upper() in READ_ONLY_METHODS:
            return None
        return "%s is outside this engagement's scope: the browser may only load from it (GET and HEAD)" % host
    if _covers(_policy["read_only"], host):
        if method is None or method.upper() in READ_ONLY_METHODS:
            return None
        return "%s takes only GET and HEAD from this sandbox (a package or asset host, not a target)" % host
    return "%s is outside this engagement's scope" % host


def _flow_refusal(flow, method):
    # The Host header can name another host than the one the request goes to: both must be allowed.
    for host in {flow.request.host, flow.request.pretty_host}:
        why = _refusal(host, method, _peer(flow))
        if why:
            return why
    return None


def _peer(flow):
    try:
        return flow.client_conn.peername[0]
    except (AttributeError, IndexError, TypeError):
        return None


def _blocked(flow, why):
    flow.response = http.Response.make(
        403,
        ("Blocked by CN Security's egress gateway: %s. Only the engagement's scope is reachable; "
         "change the scope to test this host.\n" % why).encode(),
        {"Content-Type": "text/plain; charset=utf-8", "X-CN-Egress": "blocked"},
    )
    flow.metadata["cn_blocked"] = why


def _client(headers):
    ua = headers.get("User-Agent", "").lower()
    if "fuzz faster u fool" in ua:
        return "ffuf"
    for name in ("sqlmap", "nuclei", "ffuf", "gobuster", "nikto", "wpscan", "httpx", "curl", "wget",
                 "python-requests", "python-urllib", "aiohttp", "go-http-client", "node", "dirb", "whatweb"):
        if name in ua:
            return name
    return "tool"


class Recorder:
    def load(self, loader):
        # mitmproxy options can't be floats: a string, read by _default_rate().
        loader.add_option("cn_rps", str, "10", "Default requests per second per host (0: no pacing).")
        loader.add_option("cn_egress", bool, False, "Enforce /etc/cnsec/egress.json (the egress gateway).")

    def running(self):
        # Clients trust our CA through a bundle: the system's roots plus ours.
        try:
            ca = os.path.join(ctx.options.confdir.replace("~", os.path.expanduser("~")), "mitmproxy-ca-cert.pem")
            os.makedirs(CA_DIR, exist_ok=True)
            os.chmod(CA_DIR, 0o755)
            shutil.copyfile(ca, os.path.join(CA_DIR, "ca.pem"))
            with open(os.path.join(CA_DIR, "bundle.tmp"), "wb") as out:
                if os.path.exists(SYSTEM_BUNDLE):
                    with open(SYSTEM_BUNDLE, "rb") as sysb:
                        out.write(sysb.read())
                with open(ca, "rb") as mine:
                    out.write(b"\n" + mine.read())
            os.replace(os.path.join(CA_DIR, "bundle.tmp"), os.path.join(CA_DIR, "bundle.pem"))
            for f in ("ca.pem", "bundle.pem"):
                os.chmod(os.path.join(CA_DIR, f), 0o644)
        except Exception as e:  # recording still works for clients that don't verify
            _emit({"event": "ca_error", "error": str(e)})
        threading.Thread(target=_watch_stdin, daemon=True).start()
        _emit({"event": "ready", "port": ctx.options.listen_port})

    def http_connect(self, flow: http.HTTPFlow):
        cred = _credentials(flow.request.headers)
        if cred:
            _runs[flow.client_conn.id] = cred
        flow.request.headers.pop("Proxy-Authorization", None)
        # A tunnel only to a host something may go to; the method is checked
        # on each request inside it.
        why = _flow_refusal(flow, None)
        if why:
            flow.metadata["cn_run"] = cred[0] if cred else ""
            _blocked(flow, why)

    def client_disconnected(self, client):
        _runs.pop(client.id, None)

    async def request(self, flow: http.HTTPFlow):
        cred = _credentials(flow.request.headers) or _runs.get(flow.client_conn.id)
        flow.request.headers.pop("Proxy-Authorization", None)
        run, rps = cred if cred else ("", None)
        flow.metadata["cn_run"] = run
        why = _flow_refusal(flow, flow.request.method)
        if why:
            _blocked(flow, why)
            return
        rate = rps if rps is not None else _default_rate()
        waited = 0.0
        if rate and rate > 0:
            host = flow.request.pretty_host.lower()
            async with _lock:
                now = time.monotonic()
                h = _hosts.setdefault(host, {"next": now, "hold": 0.0, "backoff": 0.0})
                start = max(now, h["next"], h["hold"])
                h["next"] = start + 1.0 / rate
            waited = start - now
            if waited > 0:
                await asyncio.sleep(waited)
        flow.metadata["cn_paced"] = round(waited * 1000)
        flow.metadata["cn_started"] = time.time()

    def response(self, flow: http.HTTPFlow):
        host = flow.request.pretty_host.lower()
        h = _hosts.get(host)
        if h is not None:
            if flow.response.status_code in (429, 503):
                wait = None
                ra = flow.response.headers.get("Retry-After", "")
                if ra.strip().isdigit():
                    wait = float(ra.strip())
                h["backoff"] = min(MAX_BACKOFF, wait if wait is not None else max(2.0, h["backoff"] * 2))
                h["hold"] = time.monotonic() + h["backoff"]
            else:
                h["backoff"] = 0.0
        self._record(flow)

    def error(self, flow: http.HTTPFlow):
        self._record(flow)
        # Without the proxy the program would see the connection fail (a
        # refused port, TLS to a plain HTTP port). A "502" from us instead
        # would look like a real server, so close the connection.
        if flow.response is None and flow.killable:
            flow.kill()

    def _record(self, flow: http.HTTPFlow):
        req, resp = flow.request, flow.response
        started = flow.metadata.get("cn_started") or req.timestamp_start or time.time()
        end = (resp.timestamp_end if resp and resp.timestamp_end else None) or time.time()
        out = {
            "run": flow.metadata.get("cn_run", ""),
            "client": _client(req.headers),
            "method": req.method,
            "url": req.pretty_url,
            "req_headers": [[k, v] for k, v in req.headers.items(multi=True)],
            "req_body": _text(req.get_content(strict=False), req.headers.get("Content-Type")),
            "started": started,
            "ms": max(0, round((end - started) * 1000)),
            "paced_ms": flow.metadata.get("cn_paced", 0),
        }
        if flow.server_conn and flow.server_conn.peername:
            out["remote"] = "%s:%s" % flow.server_conn.peername[:2]
        if resp is not None:
            out.update({
                "status": resp.status_code,
                "reason": resp.reason,
                "resp_headers": [[k, v] for k, v in resp.headers.items(multi=True)],
                "resp_body": _text(resp.get_content(strict=False), resp.headers.get("Content-Type")),
                "mime": resp.headers.get("Content-Type", "").split(";")[0].strip(),
                "size": len(resp.raw_content or b""),
            })
        if flow.error:
            out["error"] = str(flow.error)
        if flow.metadata.get("cn_blocked"):
            out["error"] = "blocked by the egress gateway: " + flow.metadata["cn_blocked"]
        _emit(out)


addons = [Recorder()]
