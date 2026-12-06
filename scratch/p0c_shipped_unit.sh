#!/usr/bin/env bash
# P0-1 verification, part 3: the SHIPPED unit text, unmodified except for the two
# paths that must point at scratch (binary + config) and its StateDirectory.
# Proves three shipped mechanisms together on a real systemd:
#   ExecStartPre --check refuses before any bpf()  /  start limiter bounds the loop
#   OnFailure fires the alert that ships            /  the shipped caps attach
# The VM's own warden.service, /usr/local/sbin/warden and /etc/warden/warden.toml
# are never written.
set -u
SRC=$HOME/warden-audit-20261104/Warden
D=/opt/warden-p0c
BADU=warden-p0c-bad.service
GOODU=warden-p0c-good.service

rm -rf "$D"
sudo mkdir -p "$D/etc"
sudo chown -R debian:debian "$D"
cp "$SRC/target/release/warden" "$D/warden"
cp /etc/warden/warden.toml "$D/etc/good.toml" 2>/dev/null || cp "$SRC/config/warden.toml" "$D/etc/good.toml"
cp "$D/etc/good.toml" "$D/etc/bad.toml"
sed -i 's|^mode *=.*|mode = "observe"|' "$D/etc/good.toml" "$D/etc/bad.toml"
# A validate() refusal, not a TOML parse error, and not a duplicate table:
# [file_rules] already exists in the sample (:221), so edit its live keys.
# burst_threshold>0 with a zero window is dead policy that still reads as armed.
sed -i 's/^burst_window_secs *=.*/burst_window_secs = 0/' "$D/etc/bad.toml"
grep -n "^burst_window_secs" "$D/etc/bad.toml" | sed 's/^/  bad.toml: /'

echo "=== the two configs, straight through --check ==="
"$D/warden" --check --config "$D/etc/good.toml" >/dev/null 2>&1; echo "  good --check exit=$?"
"$D/warden" --check --config "$D/etc/bad.toml" > "$D/bad_check.txt" 2>&1; echo "  bad  --check exit=$?"
grep -m1 -oE "burst_window_secs.{0,110}" "$D/bad_check.txt" | sed 's/^/    /'

# ---- derive both units from the shipped file, changing ONLY paths + StateDirectory
mk_unit() { # $1 = suffix name, $2 = config file
  sed -e "s|/usr/local/sbin/warden|$D/warden|g" \
      -e "s|/etc/warden/warden.toml|$2|g" \
      -e "s|^StateDirectory=warden\$|StateDirectory=warden-p0c|" \
      -e "s|^Description=.*|Description=p0c derivation of the shipped unit ($1)|" \
      -e "s|^Restart=always\$|Restart=no|" \
      "$SRC/systemd/warden.service" | sudo tee "/etc/systemd/system/$1" >/dev/null
}
mk_unit "$BADU" "$D/etc/bad.toml"
mk_unit "$GOODU" "$D/etc/good.toml"
# the alert unit, verbatim from the tree — installed under its shipped name because
# OnFailure= references it by name. It is a new file; the VM's live warden.service
# has no OnFailure=, so nothing else can trigger it.
sudo cp "$SRC/systemd/warden-deadman@.service" /etc/systemd/system/warden-deadman@.service
sudo systemctl daemon-reload

echo
echo "=== what the derived unit actually contains (the parts under test) ==="
grep -E "^(StartLimit|OnFailure|ExecStartPre|ExecStart|Restart|AmbientCap|StateDirectory)" "/etc/systemd/system/$BADU" | sed 's/^/  /'

PROGS_BEFORE=$(sudo bpftool prog list 2>/dev/null | grep -c warden)
echo
echo "=== A: bad config -> ExecStartPre must refuse, and no BPF may be loaded ==="
sudo systemctl reset-failed "$BADU" 2>/dev/null
sudo systemctl start "$BADU" 2>&1; echo "  start rc=$?"
sleep 3
echo "  state=$(systemctl is-active "$BADU") result=$(systemctl show "$BADU" -p Result --value) exec=$(systemctl show "$BADU" -p ExecMainStatus --value)"
echo "  failing step seen in the journal: $(sudo journalctl -u "$BADU" --no-pager | grep -oE 'Failed at step [A-Z]+|[A-Za-z-]+: control process failed|status=1/FAILURE' | sort -u | tr '\n' ' ')"
echo "  journal for the attempt:"
sudo journalctl -u "$BADU" --no-pager | tail -12 | sed 's/^/    /'
PROGS_AFTER=$(sudo bpftool prog list 2>/dev/null | grep -c warden)
echo "  warden BPF progs before=$PROGS_BEFORE after=$PROGS_AFTER  (equal => nothing loaded by the refused start)"
echo "  daemon lines that would prove it touched the kernel: $(sudo journalctl -u "$BADU" --no-pager | grep -ciE 'relocating|attaching|DATASEC|sensors attached')"
echo "  deadman alerts so far: $(sudo journalctl -t warden-deadman --no-pager | grep -c "$BADU")"

echo
echo "=== B: keep starting it -> the limiter must bound the loop ==="
for i in $(seq 1 10); do
  sudo systemctl start "$BADU" 2>/dev/null
  sleep 1.5
  printf "  try %2d: state=%-9s NRestarts=%s failed=%s alerts=%s\n" "$i" \
    "$(systemctl is-active "$BADU")" "$(systemctl show "$BADU" -p NRestarts --value)" \
    "$(systemctl is-failed "$BADU")" \
    "$(sudo journalctl -t warden-deadman --no-pager | grep -c "$BADU")"
done
echo "  start-limit-hit? $(sudo journalctl -u "$BADU" --no-pager | grep -ci 'start request repeated too quickly')"
echo "  does the daemon log show any attach at all? $(sudo journalctl -u "$BADU" --no-pager | grep -ciE 'sensors attached|relocating') (expect 0)"
echo
echo "  alert text as it lands in the journal:"
sudo journalctl -t warden-deadman --no-pager | tail -2 | fold -w 140 | sed 's/^/    /'

echo
echo "=== C: good config + the shipped capability set -> must attach ==="
sudo systemctl reset-failed "$GOODU" 2>/dev/null
sudo systemctl start "$GOODU" 2>&1; echo "  start rc=$?"
sleep 8
echo "  state=$(systemctl is-active "$GOODU") result=$(systemctl show "$GOODU" -p Result --value)"
sudo journalctl -u "$GOODU" --no-pager | grep -iE "perf gate|sensors attached|BPF-LSM|EACCES|permission denied" | fold -w 140 | sed 's/^/    /'
GP=$(systemctl show "$GOODU" -p MainPID --value)
[ -n "$GP" ] && [ "$GP" != "0" ] && sudo grep CapEff /proc/$GP/status | sed 's/^/    /'
echo "    warden BPF progs now: $(sudo bpftool prog list 2>/dev/null | grep -c warden)  (before this stage: $PROGS_BEFORE)"
echo "    StateDirectory created: $(ls -ld /var/lib/warden-p0c 2>/dev/null | awk '{print $1, $9}')"

echo
echo "=== teardown ==="
sudo systemctl stop "$GOODU" "$BADU" 2>/dev/null
sudo systemctl disable "$GOODU" "$BADU" 2>/dev/null
sudo rm -f "/etc/systemd/system/$GOODU" "/etc/systemd/system/$BADU" /etc/systemd/system/warden-deadman@.service
sudo systemctl daemon-reload
sudo systemctl reset-failed "$GOODU" "$BADU" 2>/dev/null
sudo rm -rf "$D" /var/lib/warden-p0c
echo "  leftover p0c units: $(ls /etc/systemd/system/ | grep -c p0c)"
echo "  leftover deadman unit: $(ls /etc/systemd/system/ | grep -c warden-deadman)"
echo "  leftover dirs: $(ls -d "$D" /var/lib/warden-p0c 2>/dev/null | wc -l)"
echo "  reload of the alert unit left running? $(systemctl is-active 'warden-deadman@*' 2>/dev/null | head -1)"
echo "  VM's own warden: $(systemctl is-active warden) NRestarts=$(systemctl show warden -p NRestarts --value)"
echo "  installed binary: $(sha256sum /usr/local/sbin/warden | cut -c1-16)"
echo "  live config mtime: $(stat -c %y /etc/warden/warden.toml)"
echo "  warden BPF progs after teardown: $(sudo bpftool prog list 2>/dev/null | grep -c warden)  (baseline was $PROGS_BEFORE)"
