# CN Security's egress gateway: the only way out of a sandbox.
#
# A sandbox has no network of its own: a private cable (link.sh) joins it to
# this container, which sits on the outside network. It answers the sandbox's DNS
# (allowed names only), forwards its packets only to allowed addresses, and
# runs the recording proxy (cn_record.py), which allows only allowed hosts and
# read-only requests to package hosts. Nothing inside the sandbox can change
# it: the sandbox has no network-admin rights and no way into this container.
#
#   docker build -t cn-egress:v1 -f sandbox/egress/Dockerfile sandbox
FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends iptables iproute2 dnsmasq netcat-openbsd procps ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir mitmproxy==10.4.2

COPY cn_record.py /opt/cnsec/cn_record.py
COPY egress/egress-init.sh egress/link.sh egress/egress_policy.py /opt/cnsec/
RUN chmod 755 /opt/cnsec/egress-init.sh /opt/cnsec/link.sh /opt/cnsec/egress_policy.py \
 && mkdir -p /etc/cnsec && rm -f /etc/dnsmasq.d/*

CMD ["sleep", "infinity"]
