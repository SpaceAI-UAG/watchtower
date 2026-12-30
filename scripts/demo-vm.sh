#!/bin/sh
# Build and install the synthetic Linux demo in the dedicated Lima VM.
set -eu
cd "$(dirname "$0")/.."
command -v limactl >/dev/null
command -v uv >/dev/null

status=$(limactl list --format '{{.Status}}' watchtower 2>/dev/null || true)
case "$status" in
  Running) ;;
  Stopped) limactl start --tty=false watchtower ;;
  "") limactl start --name=watchtower --vm-type=vz --cpus=2 --memory=4 \
        --disk=20 --mount-none --containerd=none --tty=false \
        --set '.ssh.overVsock=false' template:ubuntu-lts ;;
  *) echo "Unexpected VM state: $status" >&2; exit 1 ;;
esac

bundle=$(mktemp -d)
guest_dir=$(limactl shell watchtower mktemp -d /tmp/watchtower-demo.XXXXXX)
cleanup() {
  rm -rf "$bundle"
  limactl shell watchtower rm -rf "$guest_dir"
}
trap cleanup EXIT HUP INT TERM
uv build --wheel --out-dir "$bundle/dist"
uv export --frozen --no-dev --no-emit-project --no-hashes --output-file "$bundle/requirements.txt" >/dev/null
limactl copy -r "$bundle/dist" "$bundle/requirements.txt" deploy scripts "watchtower:$guest_dir/"

limactl shell watchtower bash -s -- "$guest_dir" <<'GUEST'
set -eu
cd "$1"
if ! test -x "$HOME/.local/bin/uv"; then python3 scripts/bootstrap_uv.py; fi
sudo -n env UV_BIN="$HOME/.local/bin/uv" sh scripts/deploy-stand.sh dist/*.whl requirements.txt
sudo -n install -m 0644 deploy/watchtower-demo.service deploy/watchtower-demo-validator.service \
  /etc/systemd/system/
sudo -n install -d -m 0755 /etc/systemd/system/watchtower.service.d
sudo -n tee /etc/systemd/system/watchtower.service.d/demo-validator.conf >/dev/null <<'UNIT'
[Unit]
Wants=watchtower-demo-validator.service
After=watchtower-demo-validator.service
UNIT
printf '\nvalidator_socket = "/var/lib/watchtower/demo-validator.sock"\n' \
  | sudo -n tee -a /etc/watchtower/watchtower.toml >/dev/null
sudo -n systemctl daemon-reload
sudo -n systemctl enable watchtower-demo-validator.service
sudo -n systemctl restart watchtower-demo-validator.service
sudo -n systemctl restart watchtower.service
invocation=$(sudo -n systemctl show watchtower.service -p InvocationID --value)
attempt=0
until sudo -n journalctl "_SYSTEMD_INVOCATION_ID=$invocation" --no-pager -q \
  | grep -q 'watchtower: capture_ready'; do
  attempt=$((attempt + 1))
  if test "$attempt" -ge 30; then
    sudo -n journalctl -u watchtower.service -n 20 --no-pager
    exit 1
  fi
  sleep 1
done
sudo -n systemctl enable --now watchtower-demo.service
sudo -n runuser -u watchtower -- /opt/watchtower/venv/bin/python \
  /opt/watchtower/scripts/smoke-stand.py --policy-demo
sudo -n systemctl is-active watchtower watchtower-sensor watchtower-demo-validator watchtower-demo
GUEST

attempt=0
until curl --noproxy '*' --fail --silent http://127.0.0.1:8765/api/state >/dev/null; do
  attempt=$((attempt + 1))
  if test "$attempt" -ge 30; then
    echo 'Demo port is unavailable; inspect watchtower-demo.service in the guest.' >&2
    exit 1
  fi
  sleep 1
done
echo 'Linux demo: http://127.0.0.1:8765'
echo 'Guest terminal: limactl shell watchtower'
