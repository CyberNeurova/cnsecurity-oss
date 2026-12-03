#!/bin/sh
# The gateway's firewall, set once when it starts (idempotent).
#
# Containers reach this gateway only through their private cables (cng*,
# made by link.sh). From them: only DNS and the proxy reach this container,
# and only addresses in CN-ALLOW (filled per run by egress_policy.py) are
# forwarded. Everything else is dropped. The policy starts empty: nothing gets
# out until a run's policy is applied.
set -eu
OUT_IF="$(ip -o -4 route show default | awk '{print $5; exit}')"
[ -n "$OUT_IF" ] || { echo "egress-init: no outside interface" >&2; exit 1; }

iptables -N CN-ALLOW 2>/dev/null || true
iptables -P FORWARD DROP
iptables -C FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null \
  || iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -C FORWARD -i cng+ -o "$OUT_IF" -j CN-ALLOW 2>/dev/null || iptables -A FORWARD -i cng+ -o "$OUT_IF" -j CN-ALLOW
iptables -t nat -C POSTROUTING -o "$OUT_IF" -j MASQUERADE 2>/dev/null \
  || iptables -t nat -A POSTROUTING -o "$OUT_IF" -j MASQUERADE

# What a linked container may reach on this gateway itself: DNS and the proxy.
iptables -N CN-IN 2>/dev/null || iptables -F CN-IN
iptables -A CN-IN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A CN-IN -p udp --dport 53 -j ACCEPT
iptables -A CN-IN -p tcp --dport 53 -j ACCEPT
iptables -A CN-IN -p tcp --dport 8899 -j ACCEPT
iptables -A CN-IN -j DROP
iptables -C INPUT -i cng+ -j CN-IN 2>/dev/null || iptables -I INPUT -i cng+ -j CN-IN

# DNS for linked containers: no names until a policy names them. After a
# restart, the last policy is applied again (its names and forwarding chain).
if [ -s /etc/cnsec/egress.json ]; then
  python3 /opt/cnsec/egress_policy.py < /etc/cnsec/egress.json >/dev/null
else
  printf 'interface=cng*\nbind-dynamic\nno-resolv\nno-hosts\n' > /etc/dnsmasq.d/cnsec.conf
  pkill dnsmasq 2>/dev/null || true
  dnsmasq --conf-dir=/etc/dnsmasq.d --pid-file=/run/dnsmasq.pid
fi
echo "egress-init: out=$OUT_IF"
