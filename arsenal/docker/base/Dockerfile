# amaterasu base image (amaterasu-base:latest) — Kali + ProjectDiscovery + tomnomnom.
# Tracked, slimmed successor of the gitignored dependencies/audit-sources/tooling/
# bugbounty-docker base. Slim levers vs the original:
#   - all Go tools built in a `gobuild` stage, only binaries COPY'd in (no Go
#     toolchain + no module cache in the final image: ~several GB saved)
#   - SecLists sparse-checkout (only the two referenced subtrees: ~2GB saved)
#   - kali-rolling pinned by index digest for reproducible rebuilds
# See docs/superpowers/specs/2026-11-29-reproducible-install-design.md.

# ─── Go build stage — every Go tool, binaries only land in /out ───────────────
FROM golang:1.25-bookworm AS gobuild
ENV GOBIN=/out \
    GOTOOLCHAIN=auto
# libpcap-dev: naabu links libpcap (CGO). git: a couple of installs need it.
RUN apt-get update && apt-get install -y --no-install-recommends \
      git libpcap-dev \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /out

# ProjectDiscovery suite (always latest — Kali repos lag by months)
RUN go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
RUN go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
RUN go install -v github.com/projectdiscovery/katana/cmd/katana@latest
RUN go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
RUN go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
RUN go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
RUN go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest
RUN go install -v github.com/projectdiscovery/chaos-client/cmd/chaos@latest
# tomnomnom utils (not in Kali)
RUN go install -v github.com/tomnomnom/waybackurls@latest \
 && go install -v github.com/tomnomnom/anew@latest \
 && go install -v github.com/tomnomnom/qsreplace@latest \
 && go install -v github.com/tomnomnom/gf@latest
# other Go tools (not in Kali or need latest); keep || guards for the flaky ones
RUN go install -v github.com/ffuf/ffuf/v2@latest
RUN go install -v github.com/OJ/gobuster/v3@latest
RUN go install -v github.com/hahwul/dalfox/v2@latest
RUN go install -v github.com/hakluke/hakrawler@latest
RUN go install -v github.com/lc/gau/v2/cmd/gau@latest
RUN go install -v github.com/haccer/subjack@latest
RUN go install -v github.com/Ice3man543/SubOver@latest 2>/dev/null \
 || echo "[!] SubOver install failed — skipping"
RUN go install -v github.com/owasp-amass/amass/v4/...@latest 2>/dev/null \
 || go install -v github.com/OWASP/Amass/v3/...@latest 2>/dev/null \
 || echo "[!] amass go-install failed; install manually if needed"

# ─── Final image — Kali (pinned) + apt tools + copied Go binaries ─────────────
FROM kalilinux/kali-rolling@sha256:69a9a33d98a584a537bd0f7144d20c3b6d23f3bafa9ffcf0cadf4c5f186d02ff

LABEL maintainer="amaterasu"
LABEL description="amaterasu base: Kali rolling (targeted) + ProjectDiscovery latest + tomnomnom"

# ─── Base environment ────────────────────────────────────────────────────────
ENV HOME=/root \
    DEBIAN_FRONTEND=noninteractive \
    TZ=UTC \
    PIP_BREAK_SYSTEM_PACKAGES=1
# No GOROOT/GOPATH/go on PATH: the final image carries no Go toolchain, only the
# static tool binaries COPY'd into /usr/local/bin below.
ENV PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

WORKDIR /root
RUN mkdir -p ${HOME}/toolkit ${HOME}/wordlists ${HOME}/.gf

# ─── Targeted Kali packages (NOT kali-linux-headless — that pulls ~6 GB) ──────
# Each group is a separate RUN for cache granularity + failure isolation.

# System / build essentials
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential gcc g++ make git curl wget vim nano tmux jq zsh \
    python3 python3-pip python3-dev python3-setuptools \
    ruby ruby-dev rubygems \
    perl cpanminus \
    libpcap-dev libssl-dev libffi-dev libldns-dev \
    libcurl4-openssl-dev libxml2-dev libxslt1-dev \
    libgmp-dev zlib1g-dev libwww-perl \
    iputils-ping net-tools netcat-openbsd whois dnsutils \
    awscli ca-certificates tzdata powerline fonts-powerline \
    && rm -rf /var/lib/apt/lists/*

# Network / port scanners
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap masscan \
    && rm -rf /var/lib/apt/lists/*

# DNS recon tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    dnsrecon massdns \
    && rm -rf /var/lib/apt/lists/*

# Web scanners (from Kali repos — well maintained)
RUN apt-get update && apt-get install -y --no-install-recommends \
    nikto whatweb wafw00f \
    && rm -rf /var/lib/apt/lists/*

# Exploitation / injection tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    sqlmap hydra commix \
    && rm -rf /var/lib/apt/lists/*

# Directory/path fuzzing (Kali versions are current enough)
RUN apt-get update && apt-get install -y --no-install-recommends \
    gobuster dirsearch dotdotpwn \
    && rm -rf /var/lib/apt/lists/*

# CMS scanners
RUN apt-get update && apt-get install -y --no-install-recommends \
    wpscan joomscan \
    && rm -rf /var/lib/apt/lists/*

# OSINT / recon frameworks
RUN apt-get update && apt-get install -y --no-install-recommends \
    recon-ng theharvester \
    && rm -rf /var/lib/apt/lists/*

# XSS scanner (Kali packages xsstrike)
RUN apt-get update && apt-get install -y --no-install-recommends \
    xsstrike 2>/dev/null || true && rm -rf /var/lib/apt/lists/*

# Subdomain / DNS permutation
RUN apt-get update && apt-get install -y --no-install-recommends \
    altdns fierce \
    && rm -rf /var/lib/apt/lists/*

# Timezone config
RUN ln -fs /usr/share/zoneinfo/UTC /etc/localtime && \
    dpkg-reconfigure --frontend noninteractive tzdata

# Upgrade pip only (setuptools/wheel managed by apt in Kali — don't touch them)
RUN python3 -m pip install --upgrade pip --quiet --ignore-installed 2>/dev/null || \
    python3 -m pip install pip --quiet --ignore-installed 2>/dev/null || true

# ─── Go tool binaries from the gobuild stage (no Go toolchain in final) ───────
COPY --from=gobuild /out/ /usr/local/bin/

# Pre-download nuclei templates (docker-compose mounts a host volume here)
RUN nuclei -update-templates -silent 2>/dev/null || true

# gf patterns — two curated collections (data; the gf binary came from gobuild)
RUN git clone --depth 1 https://github.com/1ndianl33t/Gf-Patterns /tmp/gf-patterns 2>/dev/null && \
    cp /tmp/gf-patterns/*.json ${HOME}/.gf/ 2>/dev/null || true && \
    git clone --depth 1 https://github.com/tomnomnom/gf /tmp/gf-src 2>/dev/null && \
    cp /tmp/gf-src/examples/*.json ${HOME}/.gf/ 2>/dev/null || true && \
    rm -rf /tmp/gf-patterns /tmp/gf-src

# ─── Python tools (pip) ──────────────────────────────────────────────────────
RUN pip3 install --quiet --ignore-installed droopescan s3scanner wafw00f 2>/dev/null || true

# ─── browser-use (AI browser with vision) — used by bb-browse / flow helpers ──
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3-venv \
    && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/browser-use-venv && \
    /opt/browser-use-venv/bin/pip install --quiet --upgrade pip && \
    /opt/browser-use-venv/bin/pip install --quiet \
        browser-use \
        langchain-anthropic \
        langchain-openai \
        langchain-google-genai \
        python-dotenv && \
    /opt/browser-use-venv/bin/python -m browser_use install --no-deps 2>/dev/null || \
    /opt/browser-use-venv/bin/playwright install chromium 2>/dev/null || true
ENV BROWSER_USE_HEADLESS=true \
    BROWSER_USE_CHROMIUM_ARGS="--no-sandbox --disable-dev-shm-usage --disable-gpu"

# ─── Python tools (git clone) ────────────────────────────────────────────────
# CloudFlair — real origin IP behind Cloudflare
RUN git clone --depth 1 https://github.com/christophetd/CloudFlair.git ${HOME}/toolkit/CloudFlair && \
    pip3 install --quiet --ignore-installed -r ${HOME}/toolkit/CloudFlair/requirements.txt && \
    chmod +x ${HOME}/toolkit/CloudFlair/cloudflair.py && \
    ln -sf ${HOME}/toolkit/CloudFlair/cloudflair.py /usr/local/bin/cloudflair

# gitGraber — search secrets in public GitHub repos
RUN git clone --depth 1 https://github.com/hisxo/gitGraber.git ${HOME}/toolkit/gitGraber && \
    pip3 install --quiet --ignore-installed -r ${HOME}/toolkit/gitGraber/requirements.txt 2>/dev/null || true && \
    chmod +x ${HOME}/toolkit/gitGraber/gitGraber.py && \
    ln -sf ${HOME}/toolkit/gitGraber/gitGraber.py /usr/local/bin/gitGraber

# XSStrike fallback (if not in Kali apt)
RUN which xsstrike 2>/dev/null || ( \
    git clone --depth 1 https://github.com/s0md3v/XSStrike.git ${HOME}/toolkit/XSStrike && \
    pip3 install --quiet --ignore-installed -r ${HOME}/toolkit/XSStrike/requirements.txt && \
    chmod +x ${HOME}/toolkit/XSStrike/xsstrike.py && \
    ln -sf ${HOME}/toolkit/XSStrike/xsstrike.py /usr/local/bin/xsstrike )

# ─── Ruby tool not in Kali — virtual-host-discovery ──────────────────────────
RUN git clone --depth 1 https://github.com/jobertabma/virtual-host-discovery.git \
        ${HOME}/toolkit/virtual-host-discovery && \
    chmod +x ${HOME}/toolkit/virtual-host-discovery/scan.rb && \
    ln -sf ${HOME}/toolkit/virtual-host-discovery/scan.rb /usr/local/bin/virtual-host-discovery

# ─── Wordlists — SecLists SPARSE (only the referenced subtrees) ───────────────
# Repo-wide, only Discovery/DNS + Discovery/Web-Content are referenced
# (arsenal/tools.yaml). Full SecLists is ~2.5GB; blob:none + sparse fetches a
# fraction. If a new wordlist path is added, extend the sparse-checkout set.
RUN git clone --depth 1 --filter=blob:none --sparse \
        https://github.com/danielmiessler/SecLists.git ${HOME}/wordlists/SecLists && \
    git -C ${HOME}/wordlists/SecLists sparse-checkout set \
        Discovery/DNS Discovery/Web-Content

# DNS resolvers list (for massdns -r)
RUN curl -fsSL "https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt" \
    -o ${HOME}/wordlists/resolvers.txt 2>/dev/null || true

# altdns permutation wordlist
RUN curl -fsSL "https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt" \
    -o ${HOME}/wordlists/altdns-words.txt 2>/dev/null || true

# ─── ZSH + oh-my-zsh ─────────────────────────────────────────────────────────
RUN git clone --depth 1 https://github.com/ohmyzsh/ohmyzsh.git ${HOME}/.oh-my-zsh && \
    git clone --depth 1 https://github.com/zsh-users/zsh-autosuggestions \
        ${HOME}/.oh-my-zsh/custom/plugins/zsh-autosuggestions && \
    git clone --depth 1 https://github.com/zsh-users/zsh-syntax-highlighting \
        ${HOME}/.oh-my-zsh/custom/plugins/zsh-syntax-highlighting && \
    chsh -s /bin/zsh

COPY .zshrc ${HOME}/.zshrc

# Subfinder provider config template
RUN mkdir -p ${HOME}/.config/subfinder
COPY configs/subfinder-config.yaml ${HOME}/.config/subfinder/provider-config.yaml

# ─── Cleanup ─────────────────────────────────────────────────────────────────
RUN apt-get clean && rm -rf /var/lib/apt/lists/* /tmp/*

WORKDIR /workspace
CMD ["zsh"]
