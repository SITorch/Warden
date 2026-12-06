#!/usr/bin/env bash
# P0-1 verification, part 2: does the NEW binary turn the anonymous attach EACCES
# into a named refusal, and does --doctor print the perf gate?
# Everything runs under /opt: a unit with ProtectHome=true cannot see /home, which
# is what invalidated the first run. Nothing here touches the VM's own
# warden.service, /usr/local/sbin/warden or /etc/warden/warden.toml.
set -u
SRC=$HOME/warden-audit-20261104/Warden
D=/opt/warden-p0b
BIN=$D/warden
CFG=$D/etc/warden.toml
rm -rf "$D"; sudo mkdir -p "$D/etc" "$D/spool"
sudo chown -R debian:debian "$D"
cp "$SRC/target/release/warden" "$BIN"
if cp /etc/warden/warden.toml "$CFG" 2>/dev/null; then echo "config source: /etc/warden/warden.toml (copy)"; else cp "$SRC/config/warden.toml" "$CFG"; echo "config source: shipped sample"; fi
# observe-only: this stage proves the attach gate, not any response path.
sed -i 's|^mode *=.*|mode = "observe"|' "$CFG"
# Keep the spool inside the scratch dir: the live daemon's StateDirectory is
# /var/lib/warden and this throwaway instance must not write into it.
if grep -qE '^[[:space:]]*#?[[:space:]]*spool_path[[:space:]]*=' "$CFG"; then
  sed -E -i "s|^[[:space:]]*#?[[:space:]]*spool_path[[:space:]]*=.*|spool_path = \"$D/spool/x.jsonl\"|" "$CFG"
  echo "spool redirected (existing key)"
elif grep -qE '^\[bridge\]' "$CFG"; then
  sudo sed -i "/^\[bridge\]/a spool_path = \"$D/spool/x.jsonl\"" "$CFG"
  echo "spool redirected (key inserted under [bridge])"
else
  printf '\n[bridge]\nspool_path = "%s"\n' "$D/spool/x.jsonl" >> "$CFG"
  echo "spool redirected (new [bridge] table)"
fi
"$BIN" --check --config "$CFG" >/dev/null 2>&1; echo "config --check exit=$?"

echo "=== host facts ==="
echo "paranoid=$(cat /proc/sys/kernel/perf_event_paranoid)  kernel=$(uname -r)"
echo "VM's own warden: $(systemctl is-active warden)  NRestarts=$(systemctl show warden -p NRestarts --value)"
echo "scratch binary sha: $(sha256sum "$BIN" | cut -c1-16)   installed: $(sha256sum /usr/local/sbin/warden | cut -c1-16)"

echo
echo "=== PROOF A: unprivileged --doctor (paranoid>1, no CAP_SYS_ADMIN) ==="
"$BIN" --doctor --config "$CFG" > "$D/doctor_user.txt" 2>&1; echo "  exit=$?"
grep -E "perf gate" "$D/doctor_user.txt" | fold -w 150 | sed 's/^/  | /'

echo
echo "=== PROOF A2: root --doctor (holds CAP_SYS_ADMIN) ==="
sudo "$BIN" --doctor --config "$CFG" > "$D/doctor_root.txt" 2>&1; echo "  exit=$?"
grep -E "perf gate" "$D/doctor_root.txt" | fold -w 150 | sed 's/^/  | /'

echo
echo "=== PROOF B: 4-cap unit (the OLD shipped capability set) ==="
cat > /tmp/p0b.service.tpl <<'EOF'
[Unit]
Description=p0b TEMPLATE
StartLimitIntervalSec=300
StartLimitBurst=8

[Service]
Type=simple
AmbientCapabilities=CAPS_HERE
CapabilityBoundingSet=CAPS_HERE
ExecStart=/opt/warden-p0b/warden --config /opt/warden-p0b/etc/warden.toml --debug
Restart=no
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/opt/warden-p0b
PrivateTmp=true
EOF
sed 's/CAPS_HERE/CAP_BPF CAP_PERFMON CAP_SYS_PTRACE CAP_KILL/g' /tmp/p0b.service.tpl | sudo tee /etc/systemd/system/p0b-4cap.service >/dev/null
sudo systemctl daemon-reload
sudo systemctl reset-failed p0b-4cap.service 2>/dev/null
sudo systemctl start p0b-4cap.service 2>&1; echo "  systemctl start rc=$?"
sleep 5
echo "  state: $(systemctl is-active p0b-4cap.service) / result=$(systemctl show p0b-4cap.service -p Result --value)"
sudo journalctl -u p0b-4cap.service --since "-60s" --no-pager | grep -iE "perf|paranoid|attach|permission denied|os error 13|CAP_SYS_ADMIN|remed|sensor|EACCES" | sed 's/^/  > /' | head -25

echo
echo "=== PROOF C: 5-cap unit (the NEW shipped capability set) ==="
sed 's/CAPS_HERE/CAP_BPF CAP_PERFMON CAP_SYS_PTRACE CAP_KILL CAP_SYS_ADMIN/g' /tmp/p0b.service.tpl | sudo tee /etc/systemd/system/p0b-5cap.service >/dev/null
sudo systemctl daemon-reload
sudo systemctl start p0b-5cap.service 2>&1; echo "  systemctl start rc=$?"
sleep 8
echo "  state: $(systemctl is-active p0b-5cap.service) / result=$(systemctl show p0b-5cap.service -p Result --value)"
sudo journalctl -u p0b-5cap.service --since "-60s" --no-pager | grep -iE "perf gate|paranoid|permission denied|attach|sensor|coverage|loaded|guard|traced" | sed 's/^/  > /' | head -25
P=$(systemctl show p0b-5cap.service -p MainPID --value)
if [ -n "$P" ] && [ "$P" != "0" ]; then
  echo "  main pid=$P caps:"; sudo grep -E "CapEff|CapBnd" /proc/$P/status | sed 's/^/    /'
  echo "  progs of this pid: $(sudo bpftool prog list 2>/dev/null | grep -c warden)"
  echo "  perf events: $(sudo ls /proc/$P/fd 2>/dev/null | wc -l) fds open"
fi
echo "  4-cap attach failures recorded today: $(sudo journalctl -u p0b-4cap.service --since "-5min" --no-pager | grep -ciE 'perf_event_paranoid')"

echo
echo "=== teardown ==="
for u in p0b-4cap p0b-5cap; do
  sudo systemctl stop $u.service 2>/dev/null
  sudo rm -f /etc/systemd/system/$u.service
done
sudo systemctl daemon-reload
sudo systemctl reset-failed p0b-4cap.service p0b-5cap.service 2>/dev/null
sudo rm -rf "$D" /tmp/p0b.service.tpl
echo "  leftover unit files: $(ls /etc/systemd/system/ | grep -c p0b)"
echo "  leftover dirs: $(ls -d /opt/warden-p0b 2>/dev/null | wc -l)"
echo "  VM's own warden: $(systemctl is-active warden)  NRestarts=$(systemctl show warden -p NRestarts --value)"
echo "  installed binary still: $(sha256sum /usr/local/sbin/warden | cut -c1-16)"
echo "  /etc/warden/warden.toml mtime: $(stat -c %y /etc/warden/warden.toml 2>/dev/null)"
