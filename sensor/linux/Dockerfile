# SentinelAI network sensor for Linux (passive flow headers only).
#
#   docker build -f sensor/linux/Dockerfile -t sentinelai-sensor sensor
#   docker run -d --name sentinel-sensor --restart unless-stopped --network host \
#     --cap-drop ALL --cap-add NET_RAW --cap-add NET_ADMIN \
#     -v sentinel-sensor-state:/app/runtime \
#     -v /etc/sentinel/sensor-credentials.json:/etc/sentinel/sensor-credentials.json:ro \
#     -e SENTINEL_SERVER=https://sentinel.example.com -e SENTINEL_INTERFACE=eth0 \
#     sentinelai-sensor
#
# The state volume keeps the sensor's identity and signing key; without it every restart looks
# like a new, unregistered sensor and the server refuses it.
# Official multi-platform Python image index (Python 3.12.16, Debian trixie).
# Refresh the digest and signed Debian snapshot together after security review.
FROM docker.io/library/python:3.12-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
# Immutable archive inputs also pin tcpdump's transitive OS dependencies. The
# archive is deliberately historical; only its Release expiry is disabled.
# Debian archive-key signatures and package hash checks remain mandatory.
RUN printf '%s\n' \
      'Types: deb' \
      'URIs: https://snapshot.debian.org/archive/debian/20261220T000000Z/' \
      'Suites: trixie trixie-updates' \
      'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg' \
      'Check-Valid-Until: no' \
      '' \
      'Types: deb' \
      'URIs: https://snapshot.debian.org/archive/debian-security/20261220T000000Z/' \
      'Suites: trixie-security' \
      'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg' \
      'Check-Valid-Until: no' \
      > /etc/apt/sources.list.d/debian.sources \
    && apt-get update \
    && apt-get install -y --no-install-recommends tcpdump \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.lock ./requirements.lock
RUN pip install --index-url https://pypi.org/simple --only-binary=:all: --require-hashes -r requirements.lock
COPY live_sensor.py response_actions.py windows_security.py ./
RUN mkdir -p /app/runtime

# Capturing packets needs the raw-socket capability, so this container runs as root inside its
# own namespace with every other capability dropped by the run command above.
CMD ["sh", "-c", "exec python live_sensor.py --server \"$SENTINEL_SERVER\" --interface \"$SENTINEL_INTERFACE\" --duration-seconds 0 --credentials-file /etc/sentinel/sensor-credentials.json --source-name \"${SENTINEL_SOURCE_NAME:-$(hostname)-linux-sensor}\""]
