#!/bin/sh
# Deploy the explicitly enabled raw-storage test stand on Ubuntu/Debian.
set -eu
if test "$(id -u)" != 0 || test "$#" != 2; then
  echo "Usage as root: UV_BIN=/path/to/uv sh scripts/deploy-stand.sh wheel.whl requirements.txt" >&2
  exit 1
fi
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_dir=$(dirname "$script_dir")
wheel_path=$(realpath "$1")
requirements_path=$(realpath "$2")
uv_bin=${UV_BIN:-uv}
umask 022

for unit in watchtower.service watchtower-sensor.service; do
  if systemctl cat "$unit" >/dev/null 2>&1; then systemctl stop "$unit"; fi
done
if ! command -v sqlite3 >/dev/null 2>&1; then
  apt-get update -qq
  apt-get install -y -qq sqlite3
fi
test -x /usr/bin/sudo.ws
if ! id watchtower >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/watchtower --shell /usr/sbin/nologin watchtower
fi
install -d -m 0755 /opt/watchtower /opt/watchtower/bin /opt/watchtower/scripts
install -m 0644 "$repo_dir/scripts/smoke-stand.py" /opt/watchtower/scripts/smoke-stand.py
ln -sfn /usr/bin/sudo.ws /opt/watchtower/bin/sudo
if ! test -x /opt/watchtower/venv/bin/python; then
  "$uv_bin" venv --python /usr/bin/python3 /opt/watchtower/venv
fi
"$uv_bin" pip install --python /opt/watchtower/venv/bin/python \
  --reinstall-package watchtower-agent -r "$requirements_path" "$wheel_path"
install -d -o watchtower -g watchtower -m 0700 /var/lib/watchtower
install -d -o root -g watchtower -m 0750 /etc/watchtower
install -o root -g watchtower -m 0640 "$repo_dir/deploy/watchtower-stand.toml" \
  /etc/watchtower/watchtower.toml

helper_path=$(/opt/watchtower/venv/bin/python - <<'PY'
import platform
from pathlib import Path
import watchtower
architecture = {"x86_64": "x86_64", "aarch64": "aarch64"}[platform.machine()]
print(Path(watchtower.__file__).parent / "_native" / f"linux-{architecture}-redirector")
PY
)
test "$(stat -c %u "$helper_path")" = 0
test -x "$helper_path"
sudoers_file=$(mktemp)
trap 'rm -f "$sudoers_file"' EXIT HUP INT TERM
cat > "$sudoers_file" <<EOF
watchtower ALL=(root) NOPASSWD: /usr/bin/echo -n
watchtower ALL=(root) NOPASSWD: SETENV: $helper_path
EOF
visudo -c -f "$sudoers_file"
install -o root -g root -m 0440 "$sudoers_file" /etc/sudoers.d/watchtower-capture
install -m 0644 "$repo_dir/deploy/watchtower-stand.service" \
  /etc/systemd/system/watchtower.service
sed "s/WATCHTOWER_UID/$(id -u watchtower)/" \
  "$repo_dir/deploy/watchtower-sensor-stand.service" \
  > /etc/systemd/system/watchtower-sensor.service
chmod 0644 /etc/systemd/system/watchtower-sensor.service
runuser -u watchtower -- /opt/watchtower/venv/bin/watchtower \
  --config /etc/watchtower/watchtower.toml init
systemctl daemon-reload
systemctl enable --now watchtower-sensor.service watchtower.service

wait_ready() {
  invocation=$(systemctl show watchtower.service -p InvocationID --value)
  attempt=0
  while test "$attempt" -lt 30; do
    if journalctl "_SYSTEMD_INVOCATION_ID=$invocation" --no-pager -q \
      | grep -q 'watchtower: capture_ready'; then return; fi
    attempt=$((attempt + 1))
    sleep 1
  done
  journalctl -u watchtower.service -n 20 --no-pager
  exit 1
}
wait_ready
install -m 0644 /var/lib/watchtower/mitmproxy/mitmproxy-ca-cert.pem \
  /usr/local/share/ca-certificates/watchtower-test-stand.crt
update-ca-certificates
systemctl restart watchtower.service
wait_ready
systemctl is-active watchtower.service watchtower-sensor.service
runuser -u watchtower -- sqlite3 /var/lib/watchtower/watchtower.sqlite3 \
  'PRAGMA integrity_check; SELECT name FROM sqlite_master WHERE type="table" ORDER BY name;'
