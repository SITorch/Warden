#!/bin/bash
# Stage 13 live witness — the kernel-side executable identity, lab VM only
# (debian@192.168.122.3, 6.12.107+deb13-amd64, BPF-LSM active).
#
# What §۷۷ left open, in one sentence: a loader that exits before Warden's userspace
# enriches the record leaves `comm` — a string the process picked with
# prctl(PR_SET_NAME) — as the only identity on the wire, and an allowlisted comm then
# silences an implant-capable load. Stage 13 stamps `(s_dev, i_ino)` of
# `current->mm->exe_file` into the record INSIDE the hook, where the task is alive by
# construction, and compares that pair against stat() of each `[bpf_rules]
# allow_loader_exes` path. None of that is provable by a unit test: the CO-RE
# relocation has to resolve on a real kernel, the verifier has to accept the read, and
# the two encodings (kernel kdev_t vs glibc st_dev) have to agree on numbers a real
# filesystem produced. This script measures all three.
#
# Shape of the measurement: `scratch/p0r_loader.c` forks, the child does one
# bpf(BPF_PROG_LOAD) of a two-instruction kprobe program and _exit()s, and the parent
# never waits. The child is therefore a ZOMBIE: its pid is still occupied
# (pidfd_open succeeds) while its mm is gone (`/proc/<pid>/exe` is ENOENT).
#
# THE RACE IS MEASURED, NOT HIDDEN. The ring record is written inside the bpf()
# syscall, so the agent's race to read /proc begins before the child has even returned
# from the load. Sometimes userspace wins (exe readable — the decision rests on the
# path, the stronger pre-existing case), sometimes the child wins (exe ENOENT, and then
# only the kernel's stamp is left). A single run therefore proves nothing either way,
# and the first version of this script learned that the hard way: `$(loader | head)`
# waited out the parent, the zombie was reaped, and every case came back readable.
# Every case now runs REPEATS loads under one agent and asserts an invariant over the
# distribution:
#
#   D1  allowlisted spoofed comm, allow_loader_exes EMPTY
#       → NO load may be convicted by the inode pair. An empty list is `None`, and
#         `None` is not `Some(false)`; a host that pinned nothing keeps exactly the
#         posture it had before this field existed.
#   D2  allowlisted spoofed comm, allow_loader_exes = /bin/sh (resolves, wrong file)
#       → EVERY unreadable-exe load must carry the kernel tell, and the numbers in it
#         must equal to_kernel_dev(stat(loader)). This is W2K-29's residual closing: a
#         name the process chose no longer clears a load whose file is known.
#   D3  comm NOT allowlisted, allow_loader_exes = the loader's own real path
#       → NO finding at all, every repeat. The name is on no list, so the silence can
#         only come from the inode match.
#   D5  allowlisted spoofed comm, allow_loader_exes = a path that cannot be stat()ed
#       → NO kernel tell, every repeat. An entry that resolves to nothing must not
#         convict; the weaker evidence decides, exactly as before.
#
# Rules this file runs under: the VM's own warden.service, /usr/local/sbin/warden and
# /etc/warden/warden.toml are never written — sha256 (taken as root, because a 0600
# file gives an unprivileged reader an empty hash and "empty == empty" proves nothing,
# report §۹۹ flaw 1) and mtime before and after, plus NRestarts. The host daemon is
# mode=observe with every kill toggle false, so it cannot act on these loads either.
# Throwaway agents run mode=observe, protect_self=false, and a bridge url on a closed
# port so nothing leaves the box. Everything written lives under /tmp/p0r_stage13 and
# is removed at the end; the throwaway BPF programs are two-instruction stubs that are
# never attached.
set -uo pipefail

BIN=${BIN:-/opt/warden-stage12/Warden/target/debug/warden}
SRC=${SRC:-/opt/warden-stage12/Warden}
D=/tmp/p0r_stage13
LOADER=$D/p0r_loader
PORT=19117
REPEATS=5

say() { printf '%s\n' "$*"; }
hr()  { say "-------------------------------------------------------------"; }
sha() { sha256sum "$1" 2>/dev/null | cut -c1-16; }
sharoot() { sudo -n sha256sum "$1" 2>/dev/null | cut -c1-16; }

[ -x "$BIN" ] || { say "no binary at $BIN"; exit 1; }
rm -rf "$D"; mkdir -p "$D"
AGENT_PIDS=(); HOLD_PIDS=()
cleanup() {
  local p
  for p in "${HOLD_PIDS[@]:-}"; do [ -n "$p" ] && sudo -n kill "$p" 2>/dev/null; done
  for p in "${AGENT_PIDS[@]:-}"; do [ -n "$p" ] && sudo -n kill "$p" 2>/dev/null; done
  sleep 1
  for p in "${AGENT_PIDS[@]:-}"; do [ -n "$p" ] && sudo -n kill -9 "$p" 2>/dev/null; done
}
trap cleanup EXIT

hr
say "Stage 13 exe-inode witness   $(date -Is)"
say "kernel   : $(uname -r)"
say "binary   : $BIN ($(sha "$BIN"))"
say "protect  : daemon $(sha /usr/local/sbin/warden)  config $(sharoot /etc/warden/warden.toml)  unit $(sharoot /etc/systemd/system/warden.service)"
HPID=$(pgrep -x warden | head -1)
NR0=$(systemctl show warden -p NRestarts --value 2>/dev/null)
say "host daemon pid ${HPID:-NONE} (mode=observe, never signalled here)  NRestarts=${NR0:-?}"
say "mtimes   : $(stat -c '%y' /usr/local/sbin/warden)  $(sudo -n stat -c '%y' /etc/warden/warden.toml 2>/dev/null)  $(stat -c '%y' /etc/systemd/system/warden.service)"
gcc -O2 -o "$LOADER" "$SRC/scratch/p0r_loader.c" 2>"$D/gcc.err" \
  || { say "loader build FAILED: $(cat "$D/gcc.err")"; exit 1; }
say "loader   : $LOADER ($(sha "$LOADER"))  repeats=$REPEATS per case"

# The pair Warden's own code computes for this path: glibc st_dev decoded to
# major/minor and re-encoded the kernel way (crate::guard::to_kernel_dev).
EXPECT=$(python3 - "$LOADER" <<'PY'
import os, sys
st = os.stat(sys.argv[1])
sd = st.st_dev
major = ((sd >> 8) & 0xFFF) | ((sd >> 32) & ~0xFFF)
minor = (sd & 0xFF) | ((sd >> 12) & ~0xFF)
print(f"dev={(major & 0xFFF) << 20 | (minor & 0xFFFFF)} ino={st.st_ino}")
PY
)
say "expected : $EXPECT  (python re-encode of stat(); coreutils says raw st_dev=$(stat -c %d "$LOADER") ino=$(stat -c %i "$LOADER"))"

mkcfg() { # mkcfg FILE ALLOW_LIST EXES_LIST
  cat > "$1" <<EOF
mode = "observe"

[protect]
protect_self = false

[bpf_rules]
allow_loaders = [$2]
allow_loader_exes = [$3]

[bridge]
url = "http://127.0.0.1:$PORT/x"
api_key = "k"
host = "p0r"
spool_path = "${1%.toml}.jsonl"
timeout_ms = 1000
backoff_ms = 100000
max_backoff_ms = 100000
EOF
}

# classify LINE — which evidence the decision rested on, from the summary's own words.
classify() {
  local l=$1
  [ -z "$l" ] && { echo NO-FINDING; return; }
  case "$l" in
    *"from a file the kernel named"*)           echo KERNEL-TELL ;;
    *"loader is STILL RUNNING"*)                echo LIVE-UNREADABLE ;;
    *"(executable unreadable)"*)                echo GONE-UNREADABLE ;;
    *" loaded an eBPF program at runtime from "*) echo EXE-READABLE ;;
    *)                                          echo OTHER ;;
  esac
}

# run_case NAME COMM ALLOW_LIST EXES_LIST — REPEATS loads under one agent.
# Leaves $D/NAME.rows with "<child>\t<class>\t<line>" per load; HIT points at it.
HIT=""
run_case() {
  local name=$1 comm=$2 allow=$3 exes=$4
  local log="$D/$name.log"
  mkcfg "$D/$name.toml" "$allow" "$exes"
  say ""
  say "  config  : allow_loaders=[$allow]  allow_loader_exes=[$exes]"
  sudo -n nohup "$BIN" --config "$D/$name.toml" >"$log" 2>&1 </dev/null &
  AGENT_PIDS+=("$!")
  sleep 4
  local agent
  agent=$(sudo -n pgrep -f "$name.toml" | while read -r p; do
            [ "$(sudo -n cat "/proc/$p/comm" 2>/dev/null)" = warden ] && echo "$p"
          done | head -1)
  if [ -z "$agent" ]; then
    say "  AGENT DID NOT START — the object did not load on this kernel. Log tail:"
    tail -12 "$log"
    return 1
  fi
  say "  agent   : pid $agent  (the new object loaded and attached on $(uname -r))"
  AGENT_PIDS+=("$agent")
  local kids=() i
  for i in $(seq 1 $REPEATS); do
    local lout="$D/$name.$i.out"
    sudo -n "$LOADER" "$comm" 30 >"$lout" 2>&1 &
    HOLD_PIDS+=("$!")
    sleep 1
    kids+=("$(sed -n 's/.*child=\([0-9]*\).*/\1/p' "$lout" | head -1)")
  done
  sleep 2
  : >"$D/$name.rows"
  say "  the $REPEATS loads, each checked while its parent still has not waited:"
  local c line cls state exelink
  for c in "${kids[@]}"; do
    line=$(grep -F "pid $c " "$log" 2>/dev/null | grep -F 'endpoint:bpf_load' | head -1)
    cls=$(classify "${line:-}")
    state=$(sudo -n awk '{print $3}' "/proc/$c/stat" 2>/dev/null)
    exelink=$(sudo -n readlink -v "/proc/$c/exe" 2>&1); elrc=$?
    printf '%s\t%s\t%s\n' "$c" "$cls" "${line:-<silent>}" >>"$D/$name.rows"
    # -v because plain readlink is SILENT on failure here (measured: rc=1, no message),
    # and a blank cell would read like "the kernel gave an empty path".
    say "    pid $c  state=$state  exe-link rc=$elrc [${exelink:-none}]  -> $cls"
  done
  sudo -n kill "$agent" 2>/dev/null
  HIT="$D/$name.rows"
}

dist() { cut -f2 "$1" | sort | uniq -c | tr '\n' ' '; }

hr
say "D1  spoofed allowlisted comm, allow_loader_exes EMPTY (nothing to compare against)"
run_case d1 warden '"warden"' '' || exit 1
say "  distribution: $(dist "$HIT")"
say "  VERDICT D1 — with nothing pinned, the inode pair must not convict"
if grep -q KERNEL-TELL "$HIT"; then
  say "    WRONG: an empty allow_loader_exes produced a conviction from the kernel pair"
else
  say "    as designed: 0/$REPEATS convicted by the pair. An unconfigured host keeps exactly"
  say "    the posture §۷۷ shipped — None is not Some(false)."
fi

hr
say "D2  spoofed allowlisted comm, allow_loader_exes = /bin/sh (resolves, and is not the loader)"
run_case d2 warden '"warden"' '"/bin/sh"' || exit 1
say "  distribution: $(dist "$HIT")"
NR_TELL=$(grep -c KERNEL-TELL "$HIT")
# A KERNEL-TELL load IS an unreadable-exe load — the tell only prints when the path
# could not be read — so it belongs in the denominator, or the invariant reads itself
# as vacuous while it is actually holding.
NR_UNREAD=$(cut -f2 "$HIT" | grep -c 'KERNEL-TELL\|LIVE-UNREADABLE\|GONE-UNREADABLE')
say "  VERDICT D2 — W2K-29's residual: an unreadable exe must now be named by the kernel"
if [ "$NR_UNREAD" = 0 ]; then
  say "    VACUOUS: userspace won all $REPEATS races, so no load needed the pair. This case"
  say "    measured nothing this run — it is not evidence either way; re-run it."
elif [ "$NR_UNREAD" != "$NR_TELL" ]; then
  say "    WRONG: $NR_UNREAD loads had no readable exe but only $NR_TELL carried the kernel tell"
else
  say "    as designed: $NR_TELL/$NR_UNREAD unreadable-exe loads carry the tell; the spoofed"
  say "    comm (on allow_loaders) cleared none of them"
fi
say "  VERDICT D2b — the numbers must be the loader's own file, not a plausible pair"
BAD=0
while IFS=$'\t' read -r pid cls line; do
  [ "$cls" = KERNEL-TELL ] || continue
  got=$(grep -oE 'dev=[0-9]+ ino=[0-9]+' <<<"$line" | head -1)
  if [ "$got" != "$EXPECT" ]; then say "    pid $pid stamped [$got] != [$EXPECT]"; BAD=1; fi
done < "$HIT"
if [ "$BAD" = 0 ] && [ "$NR_TELL" != 0 ]; then
  say "    MATCH on all $NR_TELL stamped loads: dev/ino = $EXPECT = to_kernel_dev(stat($LOADER))"
  say "    — the CO-RE read of mm->exe_file resolved on $(uname -r), the verifier accepted it,"
  say "      and the kernel's kdev_t and glibc's st_dev agree on this filesystem"
elif [ "$NR_TELL" = 0 ]; then
  say "    nothing was stamped this run (see D2 above)"
else
  say "    MISMATCH above"
fi

hr
say "D3  comm NOT allowlisted, allow_loader_exes = the loader's own real path"
run_case d3 p0rghost '' "\"$LOADER\"" || exit 1
say "  distribution: $(dist "$HIT")"
say "  VERDICT D3 — silence, and only the inode match can produce it"
if [ "$(grep -c NO-FINDING "$HIT")" = "$REPEATS" ]; then
  say "    as designed: $REPEATS/$REPEATS silent, and comm=p0rghost is on no list at all"
else
  say "    NOT AS DESIGNED: a pinned real path did not authorize every load"
  grep -v NO-FINDING "$HIT" | head -3
fi

hr
say "D5  spoofed allowlisted comm, allow_loader_exes = a path that cannot be stat()ed"
run_case d5 warden '"warden"' '"/nonexistent/p0r-loader"' || exit 1
say "  distribution: $(dist "$HIT")"
say "  VERDICT D5 — an entry that resolves to nothing is None, not Some(false)"
if grep -q KERNEL-TELL "$HIT"; then
  say "    WRONG: an unresolvable entry convicted by the inode pair"
else
  say "    as designed: fell back to the weaker evidence, exactly the pre-Stage-13 posture"
fi

hr
say "race summary — who won the /proc read, per case"
for n in d1 d2 d3 d5; do
  say "  $n: $(dist "$D/$n.rows")"
done
say "  (EXE-READABLE is not a defect: the path is the stronger evidence and that branch"
say "   never needed the pair. The stamp is what the OTHER branch has lacked since §۷۷,"
say "   which is why D2's invariant is stated over unreadable-exe loads only.)"

hr
say "teardown"
cleanup; AGENT_PIDS=(); HOLD_PIDS=()
sleep 1
say "host daemon pid ${HPID:-NONE} still $(sudo -n cat "/proc/${HPID:-0}/comm" 2>/dev/null)"
say "service: $(systemctl is-active warden)  NRestarts before=$NR0 after=$(systemctl show warden -p NRestarts --value 2>/dev/null)"
say "protect: daemon $(sha /usr/local/sbin/warden)  config $(sharoot /etc/warden/warden.toml)  unit $(sharoot /etc/systemd/system/warden.service)"
say "mtimes : $(stat -c '%y' /usr/local/sbin/warden)  $(sudo -n stat -c '%y' /etc/warden/warden.toml 2>/dev/null)  $(stat -c '%y' /etc/systemd/system/warden.service)"
say "p0r loaders still holding a zombie: $(pgrep -f "$LOADER" | tr '\n' ' ')"
say "warden processes left: $(pgrep -x warden | tr '\n' ' ')"
say "artifacts: $D ($(du -sh "$D" 2>/dev/null | cut -f1)) — four agent logs, four *.rows tables"
