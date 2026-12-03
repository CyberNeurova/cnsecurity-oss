#!/bin/sh
# Link a container to its gateway with a private cable (a veth pair). Run by
# the engine in a short-lived privileged helper (`--privileged --pid host
# --network none`), never by anything inside the sandbox.
#   link.sh <container pid> <gateway pid> <n (1-250)>
#
# The container has no other network (`--network none`): everything it sends,
# raw packets too, arrives at the gateway, on interface cng<n>. Its route and
# DNS point at the gateway, 10.250.<n>.1; it is 10.250.<n>.2.
set -eu
CPID="$1"; GPID="$2"; N="$3"
G_IF="cng$N"; C_IF="cnc$N"
GW_IP="10.250.$N.1"; C_IP="10.250.$N.2"
nsenter --net=/proc/"$GPID"/ns/net ip link del "$G_IF" 2>/dev/null || true
nsenter --net=/proc/"$CPID"/ns/net ip link del "$C_IF" 2>/dev/null || true
ip link add "$G_IF" type veth peer name "$C_IF"
ip link set "$G_IF" netns "$GPID"
ip link set "$C_IF" netns "$CPID"
nsenter --net=/proc/"$GPID"/ns/net sh -c "ip addr add $GW_IP/30 dev $G_IF && ip link set $G_IF up"
# A container speaks only as itself on its cable: a changed or forged source
# address (to pass for the browser, which may load from anywhere) is dropped.
nsenter --net=/proc/"$GPID"/ns/net sh -c "
  iptables -C INPUT -i $G_IF ! -s $C_IP -j DROP 2>/dev/null || iptables -I INPUT -i $G_IF ! -s $C_IP -j DROP
  iptables -C FORWARD -i $G_IF ! -s $C_IP -j DROP 2>/dev/null || iptables -I FORWARD -i $G_IF ! -s $C_IP -j DROP"
nsenter --net=/proc/"$CPID"/ns/net sh -c "ip link set lo up && ip addr add $C_IP/30 dev $C_IF && ip link set $C_IF up && ip route replace default via $GW_IP"
echo "link: $C_IF ($C_IP) -> $G_IF ($GW_IP)"
