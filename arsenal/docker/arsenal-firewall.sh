#!/usr/bin/env sh
# Default-DROP egress for the main arsenal container. The host has no VPN, so a
# tool that bypasses HTTP_PROXY must NOT be able to reach the internet directly.
# Allow only: loopback, DNS to the docker resolver, and TCP to the haproxy front.
set -e
HAPROXY_HOST="${HAPROXY_HOST:-haproxy}"
HAPROXY_PORT="${HAPROXY_PORT:-8888}"

iptables -P OUTPUT DROP
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
# docker embedded DNS (127.0.0.11) so proxychains/proxy_dns + name resolution work
iptables -A OUTPUT -d 127.0.0.11 -j ACCEPT
# the only permitted destination: the haproxy egress front
for ip in $(getent hosts "$HAPROXY_HOST" | awk '{print $1}'); do
    iptables -A OUTPUT -p tcp -d "$ip" --dport "$HAPROXY_PORT" -j ACCEPT
done
exec "$@"
