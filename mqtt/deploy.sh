#!/bin/sh
# Build the broker from the committed tree and install it on ovh2 (the host
# mqtt.coinos.io points at). Needs ~/.ovh-pw for sudo there.
#   mqtt/deploy.sh            install binary + unit, restart
# First install only: put MQTT_SERVER_PASSWORD=<secret> in /etc/coinos-mqtt.env
# (root 600) on ovh2, and the same secret in coinos v2's config.mqtt.password.
set -eu
cd "$(dirname "$0")"
[ -z "$(git status --porcelain .)" ] || { echo "mqtt/ has uncommitted changes"; exit 1; }
bun install --frozen-lockfile >/dev/null
bun build --compile --minify --target=bun-linux-x64 server.js --outfile /tmp/coinos-mqtt.$$
scp -q /tmp/coinos-mqtt.$$ ovh2:/tmp/coinos-mqtt
scp -q coinos-mqtt.service ovh2:/tmp/coinos-mqtt.service
rm -f /tmp/coinos-mqtt.$$
ssh ovh2 'read -r P; S() { echo "$P" | sudo -S -p "" "$@"; }
  S install -o root -g root -m 755 /tmp/coinos-mqtt /usr/local/bin/coinos-mqtt
  S install -o root -g root -m 644 /tmp/coinos-mqtt.service /etc/systemd/system/coinos-mqtt.service
  rm -f /tmp/coinos-mqtt /tmp/coinos-mqtt.service
  S systemctl daemon-reload
  S systemctl enable -q coinos-mqtt
  S systemctl restart coinos-mqtt
  sleep 1; S systemctl is-active coinos-mqtt' < ~/.ovh-pw
