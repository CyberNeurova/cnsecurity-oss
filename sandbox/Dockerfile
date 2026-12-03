# cn-sec-sandbox:v1 — the Linux "computer" the agent works in.
# Build: docker build -t cn-sec-sandbox:v1 -f sandbox/Dockerfile sandbox
# The tools an assessment expects are listed in cn_security::sandbox_tools;
# `cnsecurity doctor` checks this image against that list.
#
# Per-mission server sandbox: host uid, ephemeral.
# Local `cnsecurity serve`: persistent per-user container, root inside, with
# /workspace on the host and /home/cnsec on a named volume. That is what lets
# the agent `apt-get`/`pip`/`go install` and keep the tools between jobs.

# --- Go-based recon tools ----------------------------------------------------
FROM golang:1.26-bookworm AS go
ENV GOBIN=/out CGO_ENABLED=0
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
 && go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest \
 && go install github.com/projectdiscovery/alterx/cmd/alterx@latest \
 && go install github.com/projectdiscovery/httpx/cmd/httpx@latest \
 && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
 && go install github.com/ffuf/ffuf/v2@latest

# --- Pinned downloads ----------------------------------------------------------
# Every file is checked against the SHA-256 GitHub publishes for that release
# before it is used. To update a tool, change its version and checksum together.
# Code: gitleaks, osv-scanner, trivy. Mobile: apktool, jadx. Binary: rizin
# (x86-64 only: there is no ARM64 Linux build), Ghidra (skip with
# --build-arg WITH_GHIDRA=0; it adds about 1 GB). DNS: SecLists subdomain
# wordlists in /opt/wordlists.
FROM debian:bookworm-slim AS fetch
ARG TARGETARCH
ARG WITH_GHIDRA=1
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl unzip xz-utils \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /fetch
RUN set -eu; \
    get() { curl -fsSL --retry 3 -o "$3" "$1"; echo "$2  $3" | sha256sum -c -; }; \
    case "$TARGETARCH" in \
      amd64) GL=x64;   GL_SHA=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb; \
             OSV=amd64; OSV_SHA=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8; \
             TV=Linux-64bit; TV_SHA=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf ;; \
      arm64) GL=arm64; GL_SHA=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080; \
             OSV=arm64; OSV_SHA=983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81; \
             TV=Linux-ARM64; TV_SHA=ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3 ;; \
      *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    mkdir -p /out/bin /out/opt/apktool; \
    get "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_${GL}.tar.gz" "$GL_SHA" gitleaks.tgz; \
    tar -xzf gitleaks.tgz -C /out/bin gitleaks; \
    get "https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_${OSV}" "$OSV_SHA" /out/bin/osv-scanner; \
    chmod 755 /out/bin/osv-scanner; \
    get "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_${TV}.tar.gz" "$TV_SHA" trivy.tgz; \
    tar -xzf trivy.tgz -C /out/bin trivy; \
    get "https://github.com/iBotPeaches/Apktool/releases/download/v3.0.3/apktool_3.0.3.jar" \
        dbf930b076c6b9be08d57c449cacefc3bdd6b71ebd59b3066fc0e1f5b14f9423 /out/opt/apktool/apktool.jar; \
    get "https://github.com/skylot/jadx/releases/download/v1.5.7/jadx-1.5.7.zip" \
        1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3 jadx.zip; \
    unzip -q jadx.zip -d /out/opt/jadx; \
    if [ "$TARGETARCH" = amd64 ]; then \
      get "https://github.com/rizinorg/rizin/releases/download/v0.9.1/rizin-v0.9.1-static-x86_64.tar.xz" \
          9102249a9f0b6319c5334a2e5cf8d9cc3f2035e1d3def027c41f6a90f647e8cf rizin.txz; \
      mkdir -p /out/opt/rizin && tar -xJf rizin.txz -C /out/opt/rizin; \
    fi; \
    if [ "$WITH_GHIDRA" = 1 ]; then \
      get "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip" \
          2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67 ghidra.zip; \
      unzip -q ghidra.zip -d /out/opt && mv /out/opt/ghidra_12.2_PUBLIC /out/opt/ghidra; \
    fi; \
    # Subdomain wordlists (SecLists 2026.2) for DNS brute force in deep discovery.
    mkdir -p /out/opt/wordlists; \
    SL=https://raw.githubusercontent.com/danielmiessler/SecLists/2026.2/Discovery/DNS; \
    get "$SL/subdomains-top1million-20000.txt" 685fad386d19c3b7ecbcd18645606bc5c47a3b2339fa3d79f44c46bd9e79c1ef /out/opt/wordlists/subdomains-20k.txt; \
    get "$SL/subdomains-top1million-110000.txt" 7b8359732bdee838ecdb9ef2cd3bb9a792347dab0457fd9b33a9b152d8dc238d /out/opt/wordlists/subdomains-110k.txt; \
    rm -f /fetch/*

# --- Ghidra's decompiler for ARM64 ---------------------------------------------
# Ghidra's release ships its native decompiler for x86-64 only. On ARM64 it is
# built from the C++ source in the same release (about 30 s).
FROM debian:bookworm-slim AS natives
ARG TARGETARCH
COPY --from=fetch /out/ /out/
RUN if [ "$TARGETARCH" = arm64 ] && [ -d /out/opt/ghidra ]; then \
      apt-get update && apt-get install -y --no-install-recommends make g++ bison flex zlib1g-dev \
      && cd /out/opt/ghidra/Ghidra/Features/Decompiler/src/decompile/cpp \
      && mkdir -p ghi_opt sla_opt com_opt \
      && make -j"$(nproc)" ARCH_TYPE= ghidra_opt sleigh_opt \
      && mkdir -p ../../../os/linux_arm_64 \
      && cp ghidra_opt ../../../os/linux_arm_64/decompile \
      && cp sleigh_opt ../../../os/linux_arm_64/sleigh \
      && rm -rf ghi_opt sla_opt com_opt ghidra_opt sleigh_opt; \
    fi

# --- Java for Ghidra, apktool and jadx -----------------------------------------
# A JDK, not a JRE: Ghidra compiles its scripts. Ghidra 12.2 needs Java 25
# (application.java.min in its application.properties); keep them in step.
FROM eclipse-temurin:25-jdk@sha256:ce2ef9d2d67a68de5e196d4de9d743327c44a10b57fe02ec39f572c652cacfd3 AS jdk

# --- Runtime -----------------------------------------------------------------
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    # networking / recon
    curl wget netcat-openbsd openssl dnsutils whois iputils-ping traceroute tcpdump \
    nmap masscan sqlmap gobuster whatweb dirb \
    # HTTP / data
    httpie jq \
    # the agent's Browser (cn_core::sandbox::browser): headless Chromium, fonts so
    # pages and screenshots render, socat to relay its debugging port to the host.
    # From Debian's security updates on each rebuild: a browser must stay current.
    chromium fonts-liberation fonts-noto-color-emoji socat \
    # binaries / code / mobile (aapt: ApkAnalyze reads APK badging with it)
    file binutils xxd ripgrep aapt \
    # languages + build toolchain (agents can compile/install more)
    python3 python3-pip python3-venv pipx \
    nodejs npm ruby ruby-dev make gcc g++ libpcap-dev pkg-config \
    libwww-perl libjson-perl libnet-ssleay-perl libxml-writer-perl \
    ca-certificates git unzip zip \
    && rm -rf /var/lib/apt/lists/*

RUN pip3 install --no-cache-dir --break-system-packages \
    requests beautifulsoup4 bandit wafw00f

# semgrep in its own environment, so its dependencies can't clash with the above.
RUN PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install semgrep==1.186.0 \
 && rm -rf /root/.cache

# The recording proxy: every tool's HTTP(S) traffic goes into the run's
# Traffic view, paced per host (cn_record.py; started by the engine).
RUN PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install mitmproxy==10.4.2 \
 && rm -rf /root/.cache
COPY cn_record.py /opt/cnsec/cn_record.py

COPY --from=go /out/ /usr/local/bin/
COPY --from=go /usr/local/go /usr/local/go
COPY --from=jdk /opt/java/openjdk /opt/java/openjdk
COPY --from=natives /out/bin/ /usr/local/bin/
COPY --from=natives /out/opt/ /opt/
ENV JAVA_HOME=/opt/java/openjdk GHIDRA_HOME=/opt/ghidra
# semgrep: no usage metrics or version checks from the sandbox, and its own
# files in /tmp, not in HOME (which is the project folder in a job).
ENV SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0 \
    SEMGREP_LOG_FILE=/tmp/.semgrep/semgrep.log SEMGREP_SETTINGS_FILE=/tmp/.semgrep/settings.yml \
    SEMGREP_VERSION_CACHE_PATH=/tmp/.semgrep/version
RUN printf '#!/bin/sh\nexec java -jar /opt/apktool/apktool.jar "$@"\n' > /usr/local/bin/apktool \
 && chmod 755 /usr/local/bin/apktool \
 && ln -s /opt/jadx/bin/jadx /usr/local/bin/jadx \
 && if [ -d /opt/rizin/bin ]; then ln -s /opt/rizin/bin/* /usr/local/bin/; fi \
 && if [ -x /opt/ghidra/support/analyzeHeadless ]; then \
      printf '#!/bin/sh\n# Ghidra keeps its settings under XDG dirs, not $HOME (Java reads the home from the\n# account). In /tmp they never land in the project and work for any uid.\nd="${TMPDIR:-/tmp}/ghidra-$(id -u)"\nexport XDG_CONFIG_HOME="${XDG_CONFIG_HOME:-$d/config}" XDG_CACHE_HOME="${XDG_CACHE_HOME:-$d/cache}"\nexec /opt/ghidra/support/analyzeHeadless "$@"\n' \
        > /usr/local/bin/analyzeHeadless && chmod 755 /usr/local/bin/analyzeHeadless; \
    fi
RUN git clone --depth 1 https://github.com/sullo/nikto.git /opt/nikto \
 && ln -s /opt/nikto/program/nikto.pl /usr/local/bin/nikto \
 && chmod +x /opt/nikto/program/nikto.pl

RUN useradd -m -u 1000 -s /bin/bash cnsec \
 && mkdir -p /workspace /home/cnsec/go/bin \
 && chown -R cnsec:cnsec /workspace \
 && chown -R root:root /home/cnsec

ENV PATH="/usr/local/go/bin:/opt/java/openjdk/bin:/home/cnsec/go/bin:/home/cnsec/.local/bin:/usr/local/bin:${PATH}"
WORKDIR /workspace
USER cnsec
CMD ["sleep", "infinity"]
