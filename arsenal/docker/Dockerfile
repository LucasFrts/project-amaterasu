# --- gowitness build stage (github.com/sensepost/gowitness) ---
# Pinned to 1.26 (not 1.25 like the other build stages): gowitness@latest now
# requires go >= 1.26.0, discovered live when 1.25 failed the toolchain check.
FROM golang:1.26-bookworm AS gowitness-build
ENV CGO_ENABLED=0
RUN go install github.com/sensepost/gowitness@latest

# --- leaklens build stage (Apache-2.0, github.com/dinosn/leaklens) ---
# Pure-Go install (no vectorscan/CGO) so it links cleanly and needs no native
# deps in the final Kali image.
FROM golang:1.25-bookworm AS leaklens-build
ENV CGO_ENABLED=0
RUN go install github.com/dinosn/leaklens/cmd/leaklens@main

# --- byp4xx build stage (github.com/lobuhi/byp4xx) ---
# Upstream is a single stdlib-only Go program (no go.mod, no external deps);
# init a throwaway module and build a static binary to COPY into the final image
# (the Kali stage has no Go toolchain).
FROM golang:1.25-bookworm AS byp4xx-build
ENV CGO_ENABLED=0
# Pinned to the last commit before upstream PR #33 (2026-11-20), which broke
# the single-file build (net/http unused + wg/verbose redeclared). Full clone
# (not --depth 1) so the pinned SHA is reachable. Pin = reproducible rebuilds.
RUN git clone https://github.com/lobuhi/byp4xx /src \
 && cd /src && git checkout b337580a3a62f9af604ad29e12161573bf3c36ed \
 && go mod init byp4xx && go build -o /byp4xx .

# amaterasu A3 — extends the base amaterasu-base Kali image with the
# non-Kali extras + Metasploit (default ON). Build the base first from
# arsenal/docker/base (image: amaterasu-base:latest).
FROM amaterasu-base:latest

# leaklens binary from the build stage (no Go toolchain in the final image)
COPY --from=leaklens-build /go/bin/leaklens /usr/local/bin/leaklens
# byp4xx binary from its build stage (upstream is now Go, not a shell script)
COPY --from=byp4xx-build /byp4xx /usr/local/bin/byp4xx

# Registry tools absent from the Kali base (doctor flagged them after the
# binary-resolution fix). pip where published, git-clone + symlink otherwise.
RUN pip3 install --no-cache-dir --break-system-packages arjun \
 && for repo in ticarpi/jwt_tool punk-security/dnsreaper GerbenJavado/LinkFinder almandin/fuxploider; do \
        name=$(basename "$repo"); \
        git clone --depth 1 "https://github.com/$repo" "/opt/$name" \
        && (pip3 install --no-cache-dir --break-system-packages -r "/opt/$name/requirements.txt" || true); \
    done \
 && git clone --depth 1 https://github.com/initstring/cloud_enum /opt/cloud_enum \
 && pip3 install --no-cache-dir --break-system-packages dnspython requests requests-futures \
 # The git-cloned tools ship `#!/usr/bin/env python` shebangs, but the Kali base
 # has only python3 (no `python`) -> every one of them exits 127. Provide `python`.
 && ln -sf /usr/bin/python3 /usr/local/bin/python \
 && ln -sf /opt/jwt_tool/jwt_tool.py   /usr/local/bin/jwt_tool \
 && ln -sf /opt/dnsreaper/main.py      /usr/local/bin/dnsreaper \
 && ln -sf /opt/LinkFinder/linkfinder.py /usr/local/bin/linkfinder \
 && ln -sf /opt/fuxploider/fuxploider.py /usr/local/bin/fuxploider \
 && ln -sf /opt/cloud_enum/cloud_enum.py /usr/local/bin/cloud_enum \
 && chmod +x /usr/local/bin/jwt_tool /usr/local/bin/dnsreaper \
             /usr/local/bin/linkfinder /usr/local/bin/fuxploider /usr/local/bin/cloud_enum

# non-Kali extras
RUN git clone --depth 1 https://github.com/s0md3v/XSStrike /opt/XSStrike \
 && pip3 install --break-system-packages -r /opt/XSStrike/requirements.txt || true

# Metasploit (default ON; --build-arg WITH_METASPLOIT=false for a lean image)
ARG WITH_METASPLOIT=true
RUN if [ "$WITH_METASPLOIT" = "true" ]; then \
      apt-get update \
      && apt-get install -y --no-install-recommends metasploit-framework \
      && rm -rf /var/lib/apt/lists/*; \
    fi

# iptables — required by arsenal-firewall.sh (entrypoint). The host runs no VPN,
# so the default-DROP egress seal is the only thing stopping a proxy-ignoring
# tool from leaking the real IP. Without iptables the entrypoint exits 127 and
# the container never starts. Placed last so it never invalidates the expensive
# metasploit layer's build cache.
RUN apt-get update \
 && apt-get install -y --no-install-recommends iptables \
 && rm -rf /var/lib/apt/lists/*

# --- arsenal health probes: tools that were absent, and the canary fixture ----
# The trip-focus run (targets/trip-focus/src.trip.com/events.jsonl) proved three
# capability gaps that `which` could never see:
#   nuclei    90 runs, 0 bytes, ~10s each  -> templates were never fetched
#   gowitness 90 runs, exit 127            -> absent from the Kali base image
#   katana/leaklens  <=37 bytes / "[]"     -> no Chrome or Chromium in the image
RUN nuclei -update-templates \
 && go version >/dev/null 2>&1 || true
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      chromium nginx-light \
 && rm -rf /var/lib/apt/lists/*

# gowitness: same pattern as leaklens/byp4xx above (Go binary, built elsewhere
# and copied in) -- see the gowitness-build stage added at the top of this file.
COPY --from=gowitness-build /go/bin/gowitness /usr/local/bin/gowitness

# Container Chromium must never bypass the egress proxy: the host runs no VPN,
# so a direct browser connection leaks the operator's real IP (the chrome-MCP
# incident). Wrap the binary so every caller -- katana -headless, leaklens'
# browser capture, gowitness -- inherits the proxy and WebRTC settings.
RUN printf '%s\n' '#!/bin/sh' \
    'exec /usr/bin/chromium --headless=new --no-sandbox --disable-dev-shm-usage \\' \
    '  --proxy-server=http://haproxy:8888 \\' \
    '  --webrtc-ip-handling-policy=disable_non_proxied_udp \\' \
    '  --no-first-run --no-default-browser-check "$@"' \
    > /usr/local/bin/chrome \
 && chmod +x /usr/local/bin/chrome \
 && ln -sf /usr/local/bin/chrome /usr/local/bin/chromium-browser

# Loopback canary fixture: lets a capability probe exercise each tool's whole
# chain (binary + templates + wordlists + parser) without one packet reaching
# any target.
COPY canary/ /opt/canary/
RUN mv /opt/canary/nginx-canary.conf /etc/nginx/canary.conf \
 && mv /opt/canary/start-canary.sh /usr/local/bin/start-canary \
 && chmod +x /usr/local/bin/start-canary
