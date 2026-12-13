# JP home-broadband gateway for Render free web service.
# Mihomo pinned to v1.19.34 (first version line the vpngate-auto-sub
# project verified for OpenVPN outbound), linux-amd64-compatible build
# (Render free instances are x86_64; compatible = no AVX requirement).
# SHA-256 verified at image-build time against the value pinned below
# (computed from the official GitHub release asset on 2026-12-13;
# re-verify against the release page when bumping the version).
FROM debian:bookworm-slim

ARG MIHOMO_VERSION=v1.19.34
ARG MIHOMO_SHA256=2763f5b414527f7baf6dc57e3f82f3ab561eedf34bfd7c2f2cde1f7e592efe06

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      python3 ca-certificates curl \
 && rm -rf /var/lib/apt/lists/* \
 && curl -fsSL -o /tmp/mihomo.gz \
      "https://github.com/MetaCubeX/mihomo/releases/download/${MIHOMO_VERSION}/mihomo-linux-amd64-compatible-${MIHOMO_VERSION}.gz" \
 && echo "${MIHOMO_SHA256}  /tmp/mihomo.gz" | sha256sum -c - \
 && gunzip -c /tmp/mihomo.gz > /usr/local/bin/mihomo \
 && chmod +x /usr/local/bin/mihomo \
 && rm /tmp/mihomo.gz \
 && /usr/local/bin/mihomo -v

COPY app/ /app/
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh \
 && mkdir -p /data \
 && useradd --system --no-create-home --shell /usr/sbin/nologin gw \
 && chown -R gw:gw /data /app

# No root, no TUN, no NET_ADMIN: Mihomo OpenVPN outbound is userspace.
USER gw
ENV DATA_DIR=/data \
    MIHOMO_BIN=/usr/local/bin/mihomo \
    PORT=10000
EXPOSE 10000
ENTRYPOINT ["/entrypoint.sh"]
