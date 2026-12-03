#!/usr/bin/env python3
"""Apply one run's egress policy in the gateway (JSON on standard input).

    {"allow": ["shop.example.com", "10.0.0.0/24", "203.0.113.7"],
     "read_only": ["pypi.org", "files.pythonhosted.org"],
     "deny": ["admin.shop.example.com"]}

- `allow`: any method through the proxy, names resolved by the gateway's DNS,
  and their addresses (and IPs and ranges) forwarded on any port. A name
  covers its subdomains.
- `read_only`: GET and HEAD through the proxy only (package hosts, page assets);
  never forwarded, so a program can't talk to them directly.
- `deny`: refused even when `allow` covers them.

Writes /etc/cnsec/egress.json (read by cn_record.py on every request),
rewrites dnsmasq's names and the CN-ALLOW forwarding chain.
"""

import ipaddress
import json
import os
import socket
import subprocess
import sys

def upstream():
    """The resolver Docker gave this gateway: 127.0.0.11 on a user-defined
    network, the host's on the default bridge."""
    try:
        for line in open("/etc/resolv.conf"):
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                return parts[1]
    except OSError:
        pass
    return "127.0.0.11"


def clean(items):
    out = []
    for raw in items or []:
        s = str(raw).strip().lower().rstrip(".")
        if s and s not in out and all(c.isalnum() or c in ".-:/*_" for c in s):
            out.append(s.lstrip("*."))
    return out


def as_net(s):
    try:
        return ipaddress.ip_network(s, strict=False)
    except ValueError:
        return None


def main():
    policy = json.load(sys.stdin)
    allow, read_only, deny = clean(policy.get("allow")), clean(policy.get("read_only")), clean(policy.get("deny"))
    tmp = "/etc/cnsec/egress.json.tmp"
    with open(tmp, "w") as f:
        json.dump({"allow": allow, "read_only": read_only, "deny": deny}, f)
    os.replace(tmp, "/etc/cnsec/egress.json")

    names = [n for n in allow if as_net(n) is None]
    lines = ["interface=cng*", "bind-dynamic", "no-resolv", "no-hosts"]
    up = upstream()
    lines += [f"server=/{n}/{up}" for n in names]
    lines += [f"local=/{n}/" for n in deny if as_net(n) is None]
    with open("/etc/dnsmasq.d/cnsec.conf", "w") as f:
        f.write("\n".join(lines) + "\n")
    subprocess.run(["sh", "-c", "pkill dnsmasq; sleep 0.2; dnsmasq --conf-dir=/etc/dnsmasq.d --pid-file=/run/dnsmasq.pid"], check=False)

    targets = set()
    for n in allow:
        net = as_net(n)
        if net is not None:
            if net.version == 4:
                targets.add(str(net))
            continue
        try:
            for info in socket.getaddrinfo(n, None, socket.AF_INET):
                targets.add(info[4][0] + "/32")
        except socket.gaierror:
            pass
    denied = set()
    for n in deny:
        net = as_net(n)
        if net is not None and net.version == 4:
            denied.add(str(net))
    subprocess.run(["iptables", "-F", "CN-ALLOW"], check=True)
    for d in sorted(denied):
        subprocess.run(["iptables", "-A", "CN-ALLOW", "-d", d, "-j", "DROP"], check=True)
    for t in sorted(targets):
        subprocess.run(["iptables", "-A", "CN-ALLOW", "-d", t, "-j", "ACCEPT"], check=True)
    print(json.dumps({"forward": sorted(targets), "names": names, "read_only": read_only, "deny": deny}))


if __name__ == "__main__":
    main()
