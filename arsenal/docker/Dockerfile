# --- leaklens build stage (Apache-2.0, github.com/dinosn/leaklens) ---
# Pure-Go install (no vectorscan/CGO) so it links cleanly and needs no native
# deps in the final Kali image.
FROM golang:1.22-bookworm AS leaklens-build
ENV CGO_ENABLED=0 GOTOOLCHAIN=auto
RUN go install github.com/dinosn/leaklens/cmd/leaklens@main

# amaterasu A3 — extends the base bugbounty-toolkit Kali image with the
# non-Kali extras + Metasploit (default ON). Build the base first from
# tooling/bugbounty-docker (image: bugbounty-toolkit:latest).
FROM bugbounty-toolkit:latest

# leaklens binary from the build stage (no Go toolchain in the final image)
COPY --from=leaklens-build /go/bin/leaklens /usr/local/bin/leaklens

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
