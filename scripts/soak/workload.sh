#!/bin/bash
# Synthetic soak workload. It runs forever inside the soak.slice cgroup and
# produces exec, file and loopback-connect events for the agent to observe.
# Intensity matches the earlier 300 s bounded soak (see RC2_SOAK_PLAN.md).
set -u
WORK=${1:-/root/warden-soak/work}
mkdir -p "$WORK/files"
i=0
while :; do
  i=$((i + 1))
  # One short-lived exec.
  bash -c 'exit 0' >/dev/null 2>&1
  # Create, rename, chmod and delete a file.
  f="$WORK/files/f$((i % 64))"
  : >"$f.tmp"
  mv -f "$f.tmp" "$f"
  chmod 0600 "$f"
  rm -f "$f"
  # Two loopback TCP connects (sshd is listening; no payload is sent).
  if { exec 3<>/dev/tcp/127.0.0.1/22; } 2>/dev/null; then exec 3>&-; fi
  if { exec 4<>/dev/tcp/127.0.0.1/22; } 2>/dev/null; then exec 4>&-; fi
  sleep 0.2
done
