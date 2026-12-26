// SPDX-License-Identifier: GPL-2.0
/*
 * warden.bpf.c — Warden's in-kernel sensors (CO-RE eBPF).
 *
 * Twelve observational sensors, one ring buffer (the enforcing BPF-LSM layer
 * below adds six deny-capable guards, and the network volume block after sensor
 * 12 adds six fexit programs that write a counter map instead of a record):
 *   1. tp/sched/sched_process_exec  — every execve on the box (RCE/shell tripwire, T1)
 *   2. kprobe/security_task_kill    — a signal aimed at a PROTECTED pid    (takedown, T8)
 *   3. kprobe/security_ptrace_access_check — ptrace aimed at a PROTECTED pid (inject, T7/T8)
 *   4. kprobe/security_socket_connect — an outbound connect (C2/reverse-shell dial-out, T1/T4)
 *   5. kprobe/commit_creds          — a credential change that raises privilege (privesc, T5)
 *   6. tp/module/module_load        — a kernel module was loaded            (rootkit/LKM, T6)
 *   7. kprobe/security_inode_rename — a destructive rename                  (ransomware/tamper, T2/T9)
 *   8. kprobe/security_inode_unlink — a destructive unlink                  (ransomware/tamper, T2/T9)
 *   9. kprobe/security_inode_create — a file dropped in a persistence dir   (boot/login survival, T3)
 *  10. kprobe/security_socket_listen — a socket entered LISTEN              (bind-shell/backdoor, T4)
 *  11. kprobe/security_bpf          — a BPF program was loaded              (eBPF rootkit/stealth, T6)
 *  12. kprobe/security_sb_mount     — a filesystem was mounted              (container escape, T10)
 *
 * The kernel side is deliberately dumb: it observes, does one map lookup to
 * decide "is the victim protected?", stamps a fixed-size record, and hands it
 * to userspace over a BPF ring buffer. All judgement lives in Rust. This keeps
 * us safely inside the verifier's complexity budget and means a policy change
 * never touches kernel code.
 *
 * CO-RE: we read kernel structs through bpf_core_read / BPF_CORE_READ so one
 * compiled object is portable across kernels via BTF relocation. Built against
 * the vmlinux.h generated from THIS host's /sys/kernel/btf/vmlinux, but the
 * relocations make it portable.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "warden.h"

char LICENSE[] SEC("license") = "GPL";

/* Address families. vmlinux.h gives us the sockaddr structs but not these
 * constants; they are ABI-stable on Linux, so we name them here rather than
 * carry a magic 2/10 at the comparison site. */
#define AF_INET    2
#define AF_INET6   10
#define AF_VSOCK   40
#define ETH_P_IP   0x0800
#define ETH_P_IPV6 0x86DD
/* UAPI `union bpf_attr` flag selecting replace semantics for BPF_PROG_ATTACH. */
#ifndef BPF_F_REPLACE
#define BPF_F_REPLACE 4U
#endif
/* Route-netlink constants (uapi/linux/rtnetlink.h, if_link.h), stable UAPI. */
#define WARDEN_RTM_NEWLINK   16
#define WARDEN_RTM_SETLINK   19
#define WARDEN_IFLA_XDP      43
#define WARDEN_NLMSG_HDRLEN  16
#define WARDEN_IFINFOMSG_LEN 16
#define WARDEN_NLA_TYPE_MASK 0x3FFFU
/* Reflink/dedupe ioctl constants and UAPI request headers (uapi/linux/fs.h). */
#define WARDEN_FICLONE       0x40049409U
#define WARDEN_FICLONERANGE  0x4020940dU
#define WARDEN_FIDEDUPERANGE 0xc0189436U
#define WARDEN_DEDUPE_HDR_LEN 24U
#define WARDEN_DEDUPE_INFO_LEN 32U
#define WARDEN_DEDUPE_MAX_SCAN 127U

/* File-access constants the enforcing (BPF-LSM) programs need. vmlinux.h gives
 * us the structs but not these UAPI/VFS constants; they are ABI-stable, so we
 * name them here rather than carry magic numbers at the test site.
 *   f_mode bits (fmode_t)         — how a file was opened
 *   PROT_* (mmap prot)            — happen to share bit positions with FMODE_*
 *   errno EPERM                   — returned negated to DENY an LSM hook       */
#define FMODE_READ   0x0000001u
#define FMODE_WRITE  0x0000002u
#define FMODE_EXEC   0x0000020u
#define PROT_READ    0x1u
#define PROT_WRITE   0x2u
#define PROT_EXEC    0x4u
/* mmap flags (UAPI): whether a writable mapping can reach the file's contents.
 * MAP_PRIVATE writes are copy-on-write and never touch the inode; MAP_SHARED
 * writes do. Every executable's loader makes a private PROT_WRITE mapping of
 * its own data segment — treating that as a write to the file denied the
 * loader its own memory and killed the process at startup (seen live: a
 * guarded binary SIGSEGVs on exec while armed). */
#define MAP_SHARED   0x01u
#define MAP_PRIVATE  0x02u
#ifndef VM_SHARED
#define VM_SHARED    0x00000008ULL
#endif
/* MAY_* bits passed to security_file_permission. Note the different bit order
 * from PROT_*: MAY_EXEC is 1, MAY_WRITE is 2, MAY_READ is 4. */
#define MAY_EXEC     0x1
#define MAY_WRITE    0x2
#define MAY_READ     0x4
#define MAY_APPEND   0x8
#define EPERM        1
#define PTRACE_MODE_ATTACH 0x02u
#define PR_SET_MM          35
#define PR_SET_MM_MAP      14
#define PR_SET_MM_EXE_FILE 15
#define LSM_UNSAFE_NO_NEW_PRIVS 2
#define LSM_UNSAFE_PTRACE       4
#define LSM_UNSAFE_PTRACE_CAP   8
/* The connect-outcome codes the return probe classifies. UAPI errno numbers are
 * ABI-stable on Linux (they are the userspace contract), so — like AF_INET and
 * MAP_SHARED above — they are named here instead of carried as magic at the
 * test site. Only the ones a `connect(2)` can actually return appear; the two
 * "still in flight" codes (EINPROGRESS/EALREADY) are matched explicitly because
 * they are the ones this sensor must NOT report. */
#define ECONNREFUSED 111
#define ETIMEDOUT    110
#define EHOSTUNREACH 113
#define ENETUNREACH  101
#define EACCES       13
#define ECONNRESET   104
#define ECONNABORTED 103
#define EPIPE        32
#define EINTR        4
#define EAGAIN       11
#define EISCONN      106
#define EINPROGRESS  115
#define EALREADY     116

/* ── maps ──────────────────────────────────────────────────────────────── */

/* The event channel to userspace. 4 MiB holds the attach-window burst on a
 * slow host; the ring is lossy by contract — under flood the kernel drops
 * rather than blocking a syscall. That trade is only safe if the loss is VISIBLE, which is
 * what the `ringbuf_drops` map below is for. */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4 * 1024 * 1024);
} events SEC(".maps");

/* W-02: the ring-buffer drop counter.
 *
 * A lossy ring is indistinguishable from a quiet host unless somebody counts the
 * losses: "zero events" reads as "nothing happened" when it may mean "nothing got
 * through". Every `bpf_ringbuf_reserve` below records its own failure here, so a
 * flood that overruns the ring leaves a number behind instead of a silence.
 *
 * PERCPU_ARRAY, one slot PER EVENT KIND (index = `enum warden_event_kind`, slot 0
 * unused): one counter per CPU per sensor, so the hot path is a lock-free bump of
 * this CPU's private u64 and emitting an event never contends with another CPU
 * doing the same. `src/loader.rs` samples the copies and sums them; `src/main.rs`
 * reports the dropped/drained ratio on a timer, loudly, because a quiet log is
 * exactly the failure this counter exists to break.
 *
 * W2K-14: the index used to be 0 for everything, which made the report say "N
 * events lost" and nothing about WHERE. The operator-facing advice in that warning
 * is "mute the noisiest sensor" — unactionable without per-sensor numbers. Slot
 * count is now `WARDEN_KIND_SLOTS`, and the bound is deliberate: adding a kind is
 * a change in `warden.h`, this map's size, and the reader together.
 *
 * This map is embedded in `bpf/warden.bpf.o` and must ship with it — see the
 * Makefile's `bpf` target and `include_bytes_aligned!` in src/loader.rs. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, WARDEN_KIND_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
} ringbuf_drops SEC(".maps");

/* W2K-14: the mirror of `ringbuf_drops` for events that DID get through.
 *
 * Drops alone cannot tell a quiet host from a dead sensor: zero drops with zero
 * events is either "nothing happened" or "the program stopped firing" (a hook that
 * failed to attach on one kernel, a gate left muted, an ABI the verifier rejected).
 * Counting successful submits per kind makes that distinction visible from the
 * same two maps, and gives the drop ratio a per-sensor denominator instead of a
 * process-wide one. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, WARDEN_KIND_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
} ringbuf_events SEC(".maps");

/* Charge one dropped event to this CPU's counter for `kind`.
 *
 * `__sync_fetch_and_add` rather than `*n += 1`: a BPF program on this CPU can be
 * interrupted by an NMI running another Warden program that reaches the same
 * counter, so the read-modify-write has to be atomic even against the private
 * per-CPU copy. Best-effort by contract — if the lookup itself fails there is no
 * counter to charge the loss to, and the reserve that brought us here has already
 * failed, so there is nothing left to do but return.
 *
 * The bounds test is for the verifier (a variable array index must be proven in
 * range) and doubles as the ABI guard: a kind outside `WARDEN_KIND_SLOTS` is a
 * counter that silently never moves, which is the invisibility this whole map
 * exists to remove. */
static __always_inline void count_drop(__u32 kind)
{
	if (kind == 0 || kind >= WARDEN_KIND_SLOTS)
		return;
	__u64 *n = bpf_map_lookup_elem(&ringbuf_drops, &kind);
	if (n)
		__sync_fetch_and_add(n, 1);
}

/* Record one successfully reserved-and-submitted event for `kind`. Called right
 * before `bpf_ringbuf_submit`, so the counter tracks records handed to the ring,
 * not records the sensor decided to build. */
static __always_inline void count_submit(__u32 kind)
{
	if (kind == 0 || kind >= WARDEN_KIND_SLOTS)
		return;
	__u64 *n = bpf_map_lookup_elem(&ringbuf_events, &kind);
	if (n)
		__sync_fetch_and_add(n, 1);
}

/* PIDs Warden must guard: the Sentinel workers, and Warden's own agent.
 * Userspace populates this at startup and refreshes it as PIDs change. Key is
 * tgid, value is a nonzero tag byte. A signal/ptrace whose TARGET is in here is
 * what we care about — not who sends it (that's userspace's call). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, __u8);
} protected_pids SEC(".maps");

/* A small config array so userspace can flip per-sensor behaviour without a
 * reload. Slots are named in `enum warden_cfg_slot` (warden.h): index 0 gates
 * the exec sensor, 1 the connect sensor, 2 the module-load sensor, 3 the file
 * rename/unlink sensor, 4 the persistence-create sensor, 5 the listen sensor,
 * 6 the bpf-load sensor, 7 the mount sensor. Sized to CFG_SLOT_COUNT so a new
 * sensor's gate is a new enum value, not a map resize. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, CFG_SLOT_COUNT);
	__type(key, __u32);
	__type(value, __u32);
} runtime_cfg SEC(".maps");

/* Is the sensor at config slot `slot` currently emitting? Absent slot ⇒ treat
 * as emitting (fail open to observability): a config we failed to seed must not
 * silently blind a sensor. */
static __always_inline bool sensor_emitting(__u32 slot)
{
	__u32 *on = bpf_map_lookup_elem(&runtime_cfg, &slot);
	return !(on && *on == 0);
}

/* The enforcing gate. Unlike sensor_emitting (which fails OPEN so a misconfigured
 * gate never blinds a detector), the enforce arm fails CLOSED to observe-only: an
 * absent or zero slot means SHADOW (log the would-deny, allow the operation). Only
 * an explicit 1 arms real -EPERM denial. Denial is the one irreversible thing a
 * guard does — a wrong deny can lock the box out of its own files — so the safe
 * default whenever we are unsure is "do not deny", exactly inverse to emission. */
static __always_inline bool enforce_armed(void)
{
	__u32 slot = CFG_ENFORCE_ARM;
	__u32 *on = bpf_map_lookup_elem(&runtime_cfg, &slot);
	return on && *on == 1;
}

static __always_inline __u32 agent_self_tgid(void)
{
	__u32 slot = CFG_AGENT_TGID;
	__u32 *pid = bpf_map_lookup_elem(&runtime_cfg, &slot);
	return pid ? *pid : 0;
}

/* Central ring-buffer reservation — the only direct
 * `bpf_ringbuf_reserve` against the events ring in this file.
 *
 * Every sensor calls this instead of reserving inline, so a full ring can fail
 * in exactly ONE place, and that place always charges the loss to the sensor's
 * per-kind counter (`count_drop`). An uncounted reserve is the W-02 bug itself:
 * a lossy ring that looks like a quiet host.
 *
 * There is deliberately no startup gate here. A gate that returns NULL without
 * counting would hide attach-window losses — the rc.3 short soak measured 329
 * events lost in that window with a 256 KiB ring. The ring is 4 MiB instead, so
 * the startup burst fits; any real overflow is counted and reported. */
static __always_inline struct warden_event *warden_reserve_event(__u32 kind)
{
	struct warden_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_drop(kind);
		return NULL;
	}
	return e;
}

/* ── the enforcing guard map ─────────────────────────────────────────────────
 *
 * The inode identities Warden is guarding, keyed (device, inode) → policy. This
 * is the ONE map the BPF-LSM programs consult to decide deny-or-allow. Userspace
 * stat()s each configured guarded file, resolves it to (dev, ino), and installs a
 * warden_guard_policy. A hash map keyed on the resolved inode (not a path string)
 * is both cheap in-kernel and unspoofable: a symlink, hardlink, bind mount, or
 * `..` trick still lands on the same inode, and a path walk in the verifier's
 * budget is exactly what we avoid. 4096 guarded files is far more than any real
 * secret set. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct warden_inode_key);
	__type(value, struct warden_guard_policy);
} guarded_inodes SEC(".maps");

/* R30-T1-03: Kernel-observed (i_sb->s_dev, i_ino) mirror populated whenever
 * guarded_inode_storage hits in guard_inode(), so guard_fd_inode() (FICLONE /
 * FIDEDUPERANGE) enforces Btrfs subvolume and OverlayFS guards too. */
/* R43-T1-02: Non-evicting HASH map (was LRU_HASH) so guarded (s_dev, i_ino)
 * mirrors are never silently evicted under pressure. Any insert overflow sets
 * guard_kdev_overflow[0] = 1 so guard_fd_inode() fails closed while armed. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct warden_inode_key);
	__type(value, struct warden_guard_policy);
} guard_kdev_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} guard_kdev_overflow SEC(".maps");

/* RC7-091: BPF_MAP_TYPE_INODE_STORAGE (Linux 5.10+) keyed directly on kernel
 * `struct inode *` so Btrfs subvolume `anon_dev` and OverlayFS backing vs
 * overlay `s_dev` differences never miss `guarded_inodes`. */
struct {
	__uint(type, BPF_MAP_TYPE_INODE_STORAGE);
	__uint(max_entries, 0);
	__type(key, int);
	__type(value, struct warden_guard_policy);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} guarded_inode_storage SEC(".maps");

/* RC7-091: Inode-storage binding for authorized_exe on Btrfs/OverlayFS. */
struct {
	__uint(type, BPF_MAP_TYPE_INODE_STORAGE);
	__uint(max_entries, 0);
	__type(key, int);
	__type(value, struct warden_inode_key);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} authorized_exe_storage SEC(".maps");

/* W8-HI-01: Map IDs owned by Warden, populated by loader.rs at startup so
 * lsm/bpf_map denies unauthorized write-capable access to Warden's BPF maps. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 128);
	__type(key, __u32);
	__type(value, __u32);
} warden_owned_maps SEC(".maps");

/* W8-HI-02: Non-evictable kernel-managed per-task taint storage (primary). */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(max_entries, 0);
	__type(key, int);
	__type(value, __u32);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} guard_task_taint_storage SEC(".maps");

/* RASA-031: Per-TGID mirror map retained for userspace visibility / compatibility. */
/* W8-HI-02: Non-evictable HASH map (cleaned on thread-group exit) so sibling
 * threads always share TGID taint without LRU eviction. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, __u32);
} guard_task_taint SEC(".maps");

/* W8-HI-14: Per-(socket_cookie, dcid_hash) QUIC dedup so multiplexed UDP sockets
 * are never permanently blinded after a single Initial packet. */
struct warden_quic_dedup_key {
	__u64 cookie;
	__u64 dcid_hash;
};
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct warden_quic_dedup_key);
	__type(value, __u8);
} quic_dcid_dedup SEC(".maps");

/* W8-HI-15: Rate-limited dedup map for unconnected UDP sendmsg4/6 telemetry. */
struct warden_udp_send_key {
	__u32 tgid;
	__u16 dport;
	__u16 family;
	__u8  daddr[WARDEN_ADDR_LEN];
};
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct warden_udp_send_key);
	__type(value, __u64);
} udp_send_dedup SEC(".maps");

static __always_inline void set_task_taint_for(struct task_struct *task, __u32 tgid, __u32 bit)
{
	if (task) {
		__u32 *st = bpf_task_storage_get(&guard_task_taint_storage, task, 0,
						 BPF_LOCAL_STORAGE_GET_F_CREATE);
		if (st)
			__sync_fetch_and_or(st, bit);
	}
	if (tgid != 0) {
		__u32 *cur = bpf_map_lookup_elem(&guard_task_taint, &tgid);
		if (cur) {
			__sync_fetch_and_or(cur, bit);
		} else if (bpf_map_update_elem(&guard_task_taint, &tgid, &bit, BPF_NOEXIST) != 0) {
			/* EXT-01 / R24-T1-05: Concurrent sibling insert won the race (-EEXIST);
			 * re-lookup and OR atomically so no taint bit is ever silently dropped. */
			cur = bpf_map_lookup_elem(&guard_task_taint, &tgid);
			if (cur)
				__sync_fetch_and_or(cur, bit);
		}
	}
}

static __always_inline void set_task_taint(__u32 tgid, __u32 bit)
{
	struct task_struct *task = bpf_get_current_task_btf();
	set_task_taint_for(task, tgid, bit);
}

static __always_inline __u32 get_current_task_taint(__u32 tgid)
{
	struct task_struct *task = bpf_get_current_task_btf();
	__u32 *st = task ? bpf_task_storage_get(&guard_task_taint_storage, task, 0, 0) : NULL;
	__u32 task_bits = st ? *st : 0u;
	__u32 *cur = tgid ? bpf_map_lookup_elem(&guard_task_taint, &tgid) : NULL;
	__u32 tgid_bits = cur ? *cur : 0u;
	/* R24-T1-05: Merge per-task and per-TGID taint bits so sibling thread taint
	 * is never masked when the current thread already has a distinct bit set. */
	return task_bits | tgid_bits;
}

static __always_inline unsigned long expand_read_implies_exec(unsigned long prot)
{
	if ((prot & PROT_READ) && !(prot & PROT_EXEC)) {
		struct task_struct *cur = (struct task_struct *)bpf_get_current_task();
		unsigned int pers = BPF_CORE_READ(cur, personality);
		if (pers & WARDEN_READ_IMPLIES_EXEC)
			return prot | PROT_EXEC;
	}
	return prot;
}

/* What the entry half of the connect-outcome pair keeps while the dial runs.
 *
 * The endpoint must be read at ENTRY: `address` is the caller's sockaddr, and by
 * the time a kretprobe fires a blocking connect has already slept through a SYN
 * timeout, during which the task can have been moved, the buffer reused, or the
 * syscall argument frame unwound. The kernel's own copy lives on the syscall
 * stack so it is very likely still valid — "likely" is not good enough for a
 * field that ends up in an egress decision, so it is copied here instead, once,
 * while it is certainly readable.
 *
 * Keyed by tid (not pid): a connect belongs to one thread, and the return probe
 * runs on the same thread. 4096 slots is far above the concurrency this sees —
 * measured live on the deployment host, a 60 s window held 128 connects with the
 * entry and exit counters never more than one apart, i.e. nothing piled up. When
 * a store *does* fail the dial simply gets no outcome record; the CONNECT and
 * CONNECT_RESULT submit counts are what make that gap visible to the operator,
 * which is why no separate counter map is needed here. */
struct warden_connect_stash {
	__u32 family;                     /* AF_INET / AF_INET6, already validated */
	__u32 proto;                      /* sk_protocol as read at entry (0 = no claim) */
	__u32 port;                       /* destination port, host byte order */
	__u8  daddr[WARDEN_ADDR_LEN];     /* destination address, network byte order */
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 32768);
	__type(key, __u64);
	__type(value, struct warden_connect_stash);
} connect_pending SEC(".maps");

/* ── the accept pair's stash (stage 16) ──────────────────────────────────────
 * One field, because the accept is the opposite shape from the dial: a dial's
 * destination exists on the way in and its verdict only on the way out, but an
 * accept's ENTIRE flow identity — peer address, peer port, local port, transport,
 * namespace — exists only on the way out, in the child socket the protocol layer
 * has just filled. So the entry half carries nothing but the pointer to that
 * child, and the return half reads everything from it.
 *
 * Same key discipline as connect_pending: the full pid_tgid word, so two hosts of
 * the same tid in different PID namespaces cannot collide, drained by the return
 * probe even when it is about to emit nothing (see warden_on_flow). 4096 entries
 * against a measured peak of 3 outstanding accepts on the deployment host is the
 * same generous margin, for the same reason — a full map costs a record, not a
 * connection. */
struct warden_accept_stash {
	struct socket *newsock; /* the socket accept(2) is filling — set by the caller of inet_accept */
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, struct warden_accept_stash);
} accept_pending SEC(".maps");

/* set*id LSM attempt/result stash (BLIND-SPOT-1), keyed by full pid_tgid. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, struct warden_cred_attempt);
} cred_pending SEC(".maps");

/* ── the network volume totals (N-05, stage 16b) ───────────────────────────
 *
 * Keyed by the cgroup id the sending/receiving task was in at that instant —
 * monotone, never recycled, and already the identity a containerised deployment
 * is managed by. `struct warden_net_volume` in warden.h carries the full argument
 * for why neither a flow key nor a pid key was used; both were rejected because
 * nothing in this hook set sees a close, so a stale total would be inherited by
 * whoever got the identity next.
 *
 * A plain hash, not a per-CPU one: the entry has to be shared for the total to
 * mean anything, and the update path is a handful of atomic adds against one
 * 40-byte value. On the deployment host's measured traffic (≈1 active connect
 * per 107 s, ≈3.9 accepts per second on a busy listener) that is not a contended
 * lock, and the live stage of this runbook measures the difference rather than
 * assuming it.
 *
 * max_entries is the coverage bound: past 512 distinct cgroups the oldest
 * tenants keep their frozen totals while new ones are refused, and every refusal
 * is charged to WARDEN_NETVOLUME_FULL below so the reader says "incomplete"
 * instead of printing a smaller number. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, WARDEN_NET_VOLUME_MAX);
	__type(key, __u64);
	__type(value, struct warden_net_volume);
} net_volume SEC(".maps");

/* Health of the map itself: [0] bumps refused for want of a slot, [1] bumps that
 * landed. Without [1], "no cgroups have totals" is ambiguous between a host that
 * moved nothing and six fexit programs that never attached — the same
 * dead-versus-quiet ambiguity W2K-14 removed for the ring, removed here for the
 * counter path. Per-CPU so reporting health never costs the data path a lock. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, WARDEN_NETVOLUME_STATS);
	__type(key, __u32);
	__type(value, __u64);
} net_volume_stats SEC(".maps");

/* ── helpers ───────────────────────────────────────────────────────────── */

/* Fill the actor identity block that every event carries. Reads the current
 * task via CO-RE so it survives struct layout changes across kernels. */
static __always_inline void fill_actor(struct warden_event *e)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u64 uid_gid  = bpf_get_current_uid_gid();

	e->actor_pid = pid_tgid >> 32;
	e->actor_tid = (__u32)pid_tgid;
	e->actor_uid = (__u32)uid_gid;
	e->actor_ppid = BPF_CORE_READ(task, real_parent, tgid);
	e->ts_ns = bpf_ktime_get_ns();
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
}

/* Stamp the actor's executable FILE, not its name, into the record's two spare
 * __u64 slots (cap_old = super_block dev, cap_new = inode number).
 *
 * Why in the kernel: `/proc/<pid>/exe` is read by userspace some milliseconds
 * after the event, and a short-lived actor is gone by then — which is the normal
 * shape of a loader, not an anomaly (W2K-29). At that point the only identity
 * left on the record is `comm`, a string the process chose for itself with
 * prctl(PR_SET_NAME). Here, inside the hook, the task is alive by construction
 * and its `mm->exe_file` is the file the kernel is actually running, so the
 * (dev,ino) pair names that file even after the task exits and even when a
 * `hidepid=` mount denies /proc. Userspace matches it against the inode of each
 * authorized path — a claim that survives the death of the process it describes.
 *
 * Nothing is claimed when there is nothing to read: a kernel thread has no mm,
 * and an ino of 0 is what `guard_inode` already treats as "no identity" (anon /
 * pseudo-fs inodes). Leaving BOTH slots zero is the no-claim encoding, so a
 * record from an older object — which never stamped them — decodes as unknown
 * and the caller keeps its previous, weaker evidence rather than reading a
 * fabricated inode 0. These two slots are free for the kinds that call this;
 * see the per-kind field map in warden.h. */
static __always_inline __u32 classify_file_backing(struct file *f)
{
	if (!f)
		return 0;

	__u32 flags = 0;
	struct inode *inode = BPF_CORE_READ(f, f_inode);
	if (inode) {
		if (BPF_CORE_READ(inode, i_nlink) == 0)
			flags |= WARDEN_EXEC_F_UNLINKED;
		__u64 magic = BPF_CORE_READ(inode, i_sb, s_magic);
		if (magic == WARDEN_TMPFS_MAGIC)
			flags |= WARDEN_EXEC_F_TMPFS;
		else if (magic == WARDEN_RAMFS_MAGIC)
			flags |= WARDEN_EXEC_F_RAMFS;
		else if (magic == WARDEN_HUGETLBFS_MAGIC)
			flags |= WARDEN_EXEC_F_HUGETLB;
	}
	const unsigned char *dname = BPF_CORE_READ(f, f_path.dentry, d_name.name);
	__u32 dlen = BPF_CORE_READ(f, f_path.dentry, d_name.len);
	if (dname && dlen >= 6) {
		char head[6] = {};
		bpf_probe_read_kernel(head, sizeof(head), dname);
		if (head[0] == 'm' && head[1] == 'e' && head[2] == 'm' &&
		    head[3] == 'f' && head[4] == 'd' && head[5] == ':')
			flags |= WARDEN_EXEC_F_MEMFD;
	}
	return flags;
}

/* W8-HI-08 + C16B-01: Taint untrusted PROT_EXEC mappings for the REQUIRE_EXE
 * guard. Anonymous mappings are handled by the security_mmap_file/mprotect
 * kprobe paths: the LSM file pointer argument is typed trusted, so the
 * verifier prunes a file == NULL branch there. */
static __always_inline void taint_untrusted_file_exec_mmap(struct file *file)
{
	struct inode *inode = BPF_CORE_READ(file, f_inode);
	if (!inode) {
		/* R24-T1-06: Missing/unreadable inode must fail closed as untrusted. */
		__u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
		set_task_taint(tgid, WARDEN_TASK_TAINT_UNTRUSTED_EXEC_MMAP);
		return;
	}
	__u32 f_uid = (__u32)BPF_CORE_READ(inode, i_uid.val);
	__u16 f_mode = (__u16)BPF_CORE_READ(inode, i_mode);
	if (classify_file_backing(file) != 0 || f_uid != 0u || (f_mode & 0022u) != 0u) {
		__u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
		set_task_taint(tgid, WARDEN_TASK_TAINT_UNTRUSTED_EXEC_MMAP);
	}
}

static __always_inline void taint_exec_mmap(struct file *file)
{
	if (!file) {
		__u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
		set_task_taint(tgid, WARDEN_TASK_TAINT_UNTRUSTED_EXEC_MMAP);
		return;
	}
	taint_untrusted_file_exec_mmap(file);
}


static __always_inline void fill_exe_inode(struct warden_event *e,
					    bool classify_backing)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct mm_struct *mm = BPF_CORE_READ(task, mm);

	if (!mm)
		return;

	struct file *exe = BPF_CORE_READ(mm, exe_file);

	if (!exe)
		return;

	/* Only WARDEN_EXEC reuses aux for the executed file's backing flags.
	 * Keeping this a compile-time-false branch at every other call site
	 * stops clang from inlining classify_file_backing into unrelated
	 * programs (notably commit_creds, whose 6.1 verifier state space
	 * otherwise exceeds the 1M processed-instruction limit). */
	if (classify_backing)
		e->aux = classify_file_backing(exe);

	__u64 ino = BPF_CORE_READ(exe, f_inode, i_ino);

	if (ino == 0)
		return;

	__u64 dev = BPF_CORE_READ(exe, f_inode, i_sb, s_dev);
	e->exe_dev = dev;
	e->exe_ino = ino;
	/* Preserve legacy cap_old/cap_new encoding ONLY for event kinds that do not
	 * reuse cap_old/cap_new for capabilities, mount targets, or inode keys. */
	if (e->kind == WARDEN_BPFLOAD || e->kind == WARDEN_EXEC || e->kind == WARDEN_MODULE) {
		e->cap_old = dev;
		e->cap_new = ino;
	}
}

/* Stamp a victim dentry's (s_dev, i_ino) into cap_old/cap_new on WARDEN_FILE
 * events before an unlink or rename removes the path from userspace view. */
static __always_inline void fill_dentry_inode(struct warden_event *e,
					      struct dentry *dentry)
{
	if (!dentry)
		return;

	struct inode *inode = BPF_CORE_READ(dentry, d_inode);

	if (!inode)
		return;

	__u64 ino = BPF_CORE_READ(inode, i_ino);

	if (ino == 0)
		return;

	e->cap_old = BPF_CORE_READ(inode, i_sb, s_dev);
	e->cap_new = ino;
}

static __always_inline bool pid_is_protected(__u32 tgid)
{
	return bpf_map_lookup_elem(&protected_pids, &tgid) != NULL;
}

/* Pack a network record's aux2: address family in bits 0..15, transport in bits
 * 16..23, and (for the connect-outcome kind only) the outcome in bits 24..31.
 * One helper for all three producers so they cannot drift apart from each other
 * or from the decoder's masks — the family is masked on the way in for exactly
 * that reason, so a producer cannot spill into the transport field by accident.
 *
 * `sk_protocol` is a u16 in the kernels this object is built for (the field was
 * widened from u8), while the transport field on the wire is 8 bits because every
 * real IPPROTO_* number fits there. A value that does not fit is stamped as 0 —
 * "no claim" — rather than truncated into a different transport: `other` would be
 * an assertion about a protocol the record cannot carry. */
static __always_inline __u32 warden_net_aux2_ex(__u32 family, __u16 proto, __u8 outcome)
{
	if (proto > 0xFFu)
		return (family & WARDEN_NET_FAMILY_MASK) |
		       ((__u32)outcome << WARDEN_NET_RESULT_SHIFT);
	return (family & WARDEN_NET_FAMILY_MASK) |
	       ((__u32)proto << WARDEN_NET_PROTO_SHIFT) |
	       ((__u32)outcome << WARDEN_NET_RESULT_SHIFT);
}

static __always_inline __u32 warden_net_aux2(__u32 family, __u16 proto)
{
	return warden_net_aux2_ex(family, proto, WARDEN_CONNECT_NO_CLAIM);
}

/* The transport the socket carries, read off the socket rather than off the
 * syscall: `connect(2)` says nothing about it. A missing `sk` gives 0, which this
 * ABI means as "no claim", never as a protocol. */
static __always_inline __u16 warden_sock_proto(struct socket *sock)
{
	struct sock *sk = BPF_CORE_READ(sock, sk);

	if (!sk)
		return 0;
	return BPF_CORE_READ(sk, sk_protocol);
}

/* Copy a dial's destination endpoint out of a sockaddr: the port in host order,
 * the address verbatim in network order (so userspace's big-endian
 * `Ipv4Addr::from`/`Ipv6Addr::from` read them right). Shared by the two sensors
 * that see the same destination at two different moments — the attempt and its
 * result — because those two records must agree byte-for-byte or the correlation
 * in userspace is a guess. `family` is the caller's already-checked AF_INET /
 * AF_INET6; anything else never reaches here. */
static __always_inline void warden_read_dst(struct sockaddr *address, __u32 family,
					   __u32 *port, __u8 *daddr)
{
	if (family == AF_INET) {
		struct sockaddr_in *in = (struct sockaddr_in *)address;
		__be32 be_addr = BPF_CORE_READ(in, sin_addr.s_addr);

		*port = bpf_ntohs(BPF_CORE_READ(in, sin_port));
		__builtin_memset(daddr, 0, WARDEN_ADDR_LEN);
		__builtin_memcpy(daddr, &be_addr, sizeof(be_addr));
	} else { /* AF_INET6 */
		struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)address;

		*port = bpf_ntohs(BPF_CORE_READ(in6, sin6_port));
		BPF_CORE_READ_INTO(daddr, in6, sin6_addr.in6_u.u6_addr8);
	}
}

/* ── 1. exec: the RCE / reverse-shell tripwire (T1) ──────────────────────── */

SEC("tp/sched/sched_process_exec")
int warden_on_exec(struct trace_event_raw_sched_process_exec *ctx)
{
	if (!sensor_emitting(CFG_EXEC_EMIT))
		return 0; /* exec sensor muted (learning window) */

	struct warden_event *e = warden_reserve_event(WARDEN_EXEC);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_EXEC;
	fill_actor(e);
	fill_exe_inode(e, true);

	/* The executed path lives in the tracepoint's __data area at the offset
	 * packed into the low 16 bits of __data_loc_filename. Read it best-effort;
	 * a truncated/failed/header-overlapping offset leaves filename[] zeroed. */
	unsigned short off = ctx->__data_loc_filename & 0xFFFF;
	if (off >= sizeof(*ctx)) {
		bpf_probe_read_kernel_str(&e->filename, sizeof(e->filename),
					  (void *)ctx + off);
	}

	count_submit(WARDEN_EXEC);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ── 2. signal to a protected pid: the takedown tripwire (T8) ────────────── */
/*
 * security_task_kill(struct task_struct *p, struct kernel_siginfo *info,
 *                    int sig, const struct cred *cred)
 * Fires for signals delivered via the LSM path. We only emit when the TARGET
 * is one of our protected pids — a SIGKILL/STOP/TERM at Sentinel or Warden.
 */
static __always_inline int do_warden_on_task_kill(struct task_struct *p, void *info, int sig)
{
	__u32 target = BPF_CORE_READ(p, tgid);
	if (!pid_is_protected(target))
		return 0;

	/* Not every signal that reaches this hook is a takedown attempt.
	 * kill(pid, 0) is the standard "may I signal you?" probe and arrives here
	 * with sig == 0; kernel-generated signals (the OOM killer, force_sig) pass
	 * the SEND_SIG_NOINFO / SEND_SIG_PRIV sentinels — NULL or (void *)1 —
	 * instead of a userspace siginfo. Report neither: a protected process
	 * killed by the kernel's own OOM path is the host defending itself, and a
	 * zero-signal permission probe must never look like an attack.
	 *
	 * What IS left is user-aimed traffic, and the siginfo says which call aimed
	 * it — kill(2) against a process, tkill(2)/abort() inside one, sigqueue(3)
	 * with a payload, a posix timer armed to fire later. That distinction is
	 * evidence userspace cannot rebuild afterwards, so read si_code HERE, at the
	 * hook, where the pointer is still valid (W2K-04; see the define in warden.h
	 * for why a kernel-GENERATED signal never reaches this hook at all). */
	if (sig <= 0 || (unsigned long)info < 4096UL)
		return 0;

	/* BPF_CORE_READ takes the offset from BTF rather than trusting a hardcoded
	 * +8, and it yields 0 when the read fails — 0 is SI_USER, i.e. the attack
	 * class. Guessing anything gentler would hide a real takedown. */
	int si_code = BPF_CORE_READ((struct kernel_siginfo *)info, si_code);
	__u32 delivery = WARDEN_SIGDELIV_USER;
	if (si_code == WARDEN_SI_TKILL)
		delivery = WARDEN_SIGDELIV_TKILL;
	else if (si_code == WARDEN_SI_QUEUE)
		delivery = WARDEN_SIGDELIV_QUEUE;
	else if (si_code == WARDEN_SI_TIMER)
		delivery = WARDEN_SIGDELIV_TIMER;
	else if (si_code == WARDEN_SI_MESGQ)
		delivery = WARDEN_SIGDELIV_MESGQ;
	else if (si_code == WARDEN_SI_ASYNCIO)
		delivery = WARDEN_SIGDELIV_ASYNCIO;
	else if (si_code == WARDEN_SI_SIGIO)
		delivery = WARDEN_SIGDELIV_SIGIO;

	struct warden_event *e = warden_reserve_event(WARDEN_SIGNAL);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_SIGNAL;
	fill_actor(e);
	e->target_pid = target;
	e->aux = sig;
	/* Tell userspace the one thing only the hook can still see: whether the
	 * sender parents the victim. By the time this record is read, a SIGKILLed
	 * target may be gone and its ppid unknowable. */
	if (BPF_CORE_READ(p, real_parent, tgid) == (__u32)(bpf_get_current_pid_tgid() >> 32))
		e->aux2 |= WARDEN_SIGNAL_FROM_PARENT;
	/* Which call aimed the signal, in the bits above the parent flag. Userspace
	 * reads this together with actor vs target: SI_TKILL from the victim's own pid
	 * is abort()/raise() — a crash — while SI_USER from another pid is a kill. */
	e->aux2 |= (delivery << WARDEN_SIGNAL_DELIVERY_SHIFT) & WARDEN_SIGNAL_DELIVERY_MASK;

	count_submit(WARDEN_SIGNAL);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("kprobe/security_task_kill")
int BPF_KPROBE(warden_on_task_kill, struct task_struct *p, void *info, int sig)
{
	return do_warden_on_task_kill(p, info, sig);
}

SEC("fentry/security_task_kill")
int BPF_PROG(warden_on_task_kill_fentry, struct task_struct *p, struct kernel_siginfo *info, int sig)
{
	return do_warden_on_task_kill(p, info, sig);
}

/* ── 3. ptrace of a protected pid: inspect/inject tripwire (T7/T8) ───────── */
/*
 * security_ptrace_access_check(struct task_struct *child, unsigned int mode)
 * The would-be tracer is `current` (the actor); `child` is the target.
 */
static __always_inline int do_warden_on_ptrace(struct task_struct *child, unsigned int mode)
{
	/* Drop Warden's own procscan /proc/<pid> reads before ringbuf reserve.
	 * External actors inspecting Warden or any protected process still emit 100%. */
	__u32 self_tgid = agent_self_tgid();
	if (self_tgid != 0 && ((__u32)(bpf_get_current_pid_tgid() >> 32)) == self_tgid)
		return 0;

	__u32 target = BPF_CORE_READ(child, tgid);
	if (!pid_is_protected(target))
		return 0;

	struct warden_event *e = warden_reserve_event(WARDEN_PTRACE);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_PTRACE;
	fill_actor(e);
	fill_exe_inode(e, false);
	e->target_pid = target;
	e->aux = mode;

	count_submit(WARDEN_PTRACE);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("kprobe/security_ptrace_access_check")
int BPF_KPROBE(warden_on_ptrace, struct task_struct *child, unsigned int mode)
{
	return do_warden_on_ptrace(child, mode);
}

SEC("fentry/security_ptrace_access_check")
int BPF_PROG(warden_on_ptrace_fentry, struct task_struct *child, unsigned int mode)
{
	return do_warden_on_ptrace(child, mode);
}

/* ── 4. outbound connect: the C2 / reverse-shell dial-out tripwire (T1/T4) ── */
/*
 * security_socket_connect(struct socket *sock, struct sockaddr *address, int addrlen)
 * The LSM hook fires on every connect(2) before it leaves the box, for the
 * connecting task (`current` = the actor). We record the destination for TCP/UDP
 * over IPv4/IPv6 and leave the verdict — is this egress sanctioned? — entirely to
 * userspace, which holds the allowlist. The kernel side stays a dumb recorder.
 *
 * Unlike signal/ptrace we do NOT filter on a protected set here: the interesting
 * actor is the app reaching *out*, not a victim being reached. Emitting every
 * connect would be noisy, so this sensor is gated by CFG_CONNECT_EMIT and the
 * app-cgroup attribution in userspace narrows it to app-initiated egress.
 */
static __always_inline int do_warden_on_connect(struct socket *sock, struct sockaddr *address, int addrlen)
{
	if (!sensor_emitting(CFG_CONNECT_EMIT))
		return 0;

	if (!address || addrlen < (int)sizeof(sa_family_t))
		return 0;

	/* Only inet families carry a routable destination worth judging; unix
	 * sockets, netlink, etc. are local plumbing. Read the family first and
	 * bail cheaply on everything else, and validate addrlen before reading
	 * family-specific sockaddr bytes so truncated buffers never leak stack. */
	sa_family_t family = BPF_CORE_READ(address, sa_family);
	if (family == AF_INET) {
		if (addrlen < (int)sizeof(struct sockaddr_in))
			return 0;
	} else if (family == AF_INET6) {
		if (addrlen < (int)sizeof(struct sockaddr_in6))
			return 0;
	} else {
		return 0;
	}

	/* The dial's protocol is what makes this record usable as a flow: without it
	 * a UDP dial to 8.8.8.8:53 and a TCP one to the same endpoint arrive
	 * byte-identical. Read it off the socket, not off the syscall — `connect(2)`
	 * says nothing about transport. A missing sk stamps 0, which this ABI means
	 * as "no claim", never as a protocol.
	 *
	 * `sk_protocol` is a real BTF member of struct sock on both kernels this
	 * stage was verified against (see the header's note on the accessor). */
	struct warden_event *e = warden_reserve_event(WARDEN_CONNECT);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_CONNECT;
	fill_actor(e);
	e->aux2 = warden_net_aux2(family, warden_sock_proto(sock));
	warden_read_dst(address, family, &e->aux, e->daddr);

	count_submit(WARDEN_CONNECT);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("kprobe/security_socket_connect")
int BPF_KPROBE(warden_on_connect, struct socket *sock, struct sockaddr *address, int addrlen)
{
	return do_warden_on_connect(sock, address, addrlen);
}

SEC("fentry/security_socket_connect")
int BPF_PROG(warden_on_connect_fentry, struct socket *sock, struct sockaddr *address, int addrlen)
{
	return do_warden_on_connect(sock, address, addrlen);
}

/* ── 4b. the dial's RESULT: what the network actually did (N-02) ─────────── */
/*
 * __inet_stream_connect(struct socket *sock, struct sockaddr *uaddr, int addr_len,
 *                       int flags, int is3) is where a TCP connect learns its
 * verdict: `sk_stream_wait_connect()` has returned and the errno is the
 * transport's answer. This is the ONLY place in the current sensor set that can
 * distinguish "the C2 dial connected" from "it was refused", so it is worth a
 * second pair of programs — and only a pair, because the endpoint has to be read
 * on the way in and the verdict only exists on the way out.
 *
 * Why this function and not `security_socket_connect`'s return: that hook returns
 * the *LSM verdict*, not the transport outcome — a kretprobe there would report
 * success for a dial that never left the box. Why not `inet_stream_connect`
 * (its caller, also measured): both were probed on the deployment kernel and both
 * carry the same retval, so the inner one is chosen for being closer to the
 * transport and further from any future wrapper. Why not fexit: a BTF-type attach
 * takes its argument list from the target's BTF, which is precisely the N-14
 * hazard on a kernel that has not been surveyed; kprobe/kretprobe read registers
 * positionally and the retval is register-only.
 *
 * What this CANNOT see, and what the design therefore refuses to claim (all of it
 * measured with a throwaway kretprobe on the deployment kernel; see the header
 * note on enum warden_connect_outcome):
 *   - a non-blocking dial in flight. It returns -EINPROGRESS here, and 91% of the
 *     live production connects in a 60 s sample were exactly that shape — because
 *     "connect with a timeout" is implemented as non-blocking + poll by the
 *     stacks this box actually runs. No record is emitted: the outcome is not yet
 *     known, and "unknown" recorded as "refused" would be the fabrication this ABI
 *     is built to prevent.
 *   - UDP. `connect(2)` on a datagram socket only sets a tuple and returns 0, so
 *     this stream-only path never sees it; the transport byte from stage 13 is
 *     what keeps a UDP dial from being read as a TCP one.
 *   - a dial that never returns (a task killed while blocked in connect). Its
 *     stash entry is not reaped on task exit — there is no hook here for one — so
 *     it stays until a recycled pid_tgid overwrites it (the entry probe updates
 *     with BPF_ANY) or the map fills. A full map makes the update fail, and the
 *     dial then produces no verdict record: 4096 live dials in flight at once is
 *     the bound, and losing the verdict is not losing the dial, which CONNECT
 *     still reported.
 */
SEC("kprobe/__inet_stream_connect")
int BPF_KPROBE(warden_on_connect_start, struct socket *sock, struct sockaddr *address,
	       int addrlen)
{
	if (!sensor_emitting(CFG_CONNECT_RESULT_EMIT))
		return 0; /* outcome sensor muted: stash nothing */

	if (!address || addrlen < (int)sizeof(sa_family_t))
		return 0;

	sa_family_t family = BPF_CORE_READ(address, sa_family);
	if (family == AF_INET) {
		if (addrlen < (int)sizeof(struct sockaddr_in))
			return 0;
	} else if (family == AF_INET6) {
		if (addrlen < (int)sizeof(struct sockaddr_in6))
			return 0;
	} else {
		return 0;
	}

	struct warden_connect_stash st = {};

	st.family = family;
	st.proto = warden_sock_proto(sock);
	warden_read_dst(address, family, &st.port, st.daddr);

	/* The full pid_tgid word, not just the tid: two hosts of the same tid in
	 * different PID namespaces cannot collide on it, and the return probe reads
	 * the same word from the same task. */
	__u64 key = bpf_get_current_pid_tgid();

	bpf_map_update_elem(&connect_pending, &key, &st, BPF_ANY);
	return 0;
}

/* Classify a terminal retval. Numbers come from the codes this hook was measured
 * returning, plus the ones a blocking connect can reach on timeout or teardown.
 * Anything still in flight, or any shape this hook does not produce, is
 * NO_CLAIM — which the caller treats as "emit nothing", never as a category. */
static __always_inline __u8 warden_connect_outcome(long rc)
{
	switch (rc) {
	case 0:                return WARDEN_CONNECT_ESTABLISHED;
	case -ECONNREFUSED:    return WARDEN_CONNECT_REFUSED;
	case -ETIMEDOUT:       return WARDEN_CONNECT_TIMEOUT;
	case -EHOSTUNREACH:
	case -ENETUNREACH:     return WARDEN_CONNECT_UNREACHABLE;
	case -EACCES:
	case -EPERM:           return WARDEN_CONNECT_BLOCKED;
	case -ECONNRESET:
	case -ECONNABORTED:
	case -EPIPE:           return WARDEN_CONNECT_ABORTED;
	case -EINTR:           return WARDEN_CONNECT_INTERRUPTED;
	case -EAGAIN:          return WARDEN_CONNECT_WOULD_BLOCK;
	case -EISCONN:         return WARDEN_CONNECT_ALREADY;
	case -EINPROGRESS:     /* in flight — no verdict yet */
	case -EALREADY:        /* in flight, and a second non-blocking connect on it */
		return WARDEN_CONNECT_NO_CLAIM;
	default:
		/* A positive retval is not a shape this hook produces; reporting it as
		 * a failure would be a claim about a value we cannot interpret. */
		if (rc < 0)
			return WARDEN_CONNECT_FAILED_OTHER;
		return WARDEN_CONNECT_NO_CLAIM;
	}
}

SEC("kretprobe/__inet_stream_connect")
int BPF_KRETPROBE(warden_on_connect_result, long rc)
{
	__u64 key = bpf_get_current_pid_tgid();
	struct warden_connect_stash *st = bpf_map_lookup_elem(&connect_pending, &key);

	if (!st)
		return 0; /* entry half never stashed: muted, or not an inet dial */

	/* Take the copy and retire the entry BEFORE any early return. Draining even
	 * when the sensor has been muted in-flight is what keeps a recycled tid from
	 * later being handed someone else's destination. */
	struct warden_connect_stash dialed = *st;

	bpf_map_delete_elem(&connect_pending, &key);

	if (!sensor_emitting(CFG_CONNECT_RESULT_EMIT))
		return 0;

	/* The kernel returns an `int`; the kretprobe hands back the whole 64-bit
	 * register, so -ECONNREFUSED arrives as 0xFFFFFF93 and every failure would
	 * classify as NO_CLAIM — a sensor that silently reports nothing. Measured
	 * directly: the raw word for a non-blocking dial on the deployment kernel is
	 * 4294967181, i.e. 0x100000000 − 115 for -EINPROGRESS, so the value is
	 * ZERO-extended there rather than sign-extended. Truncating to 32 bits and
	 * letting the compiler sign-extend is correct for both shapes, which matters
	 * because which shape a kernel gives is not something this object verifies. */
	rc = (int)rc;

	__u8 outcome = warden_connect_outcome(rc);

	if (outcome == WARDEN_CONNECT_NO_CLAIM)
		return 0;

	struct warden_event *e = warden_reserve_event(WARDEN_CONNECT_RESULT);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_CONNECT_RESULT;
	fill_actor(e);
	e->aux2 = warden_net_aux2_ex(dialed.family, (__u16)dialed.proto, outcome);
	e->aux = dialed.port;
	__builtin_memcpy(e->daddr, dialed.daddr, sizeof(dialed.daddr));

	count_submit(WARDEN_CONNECT_RESULT);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ── 4c. the inbound ACCEPT: who was let in (N-03 accept half, N-04, N-12) ─── */
/*
 * inet_accept(struct socket *sock, struct socket *newsock, int arg) is where a
 * TCP accept stops being a syscall and becomes a socket: by the time it returns,
 * the protocol layer has installed the child `sk` and filled its 4-tuple, and
 * `current` is still the task that called accept(2). That combination is exactly
 * what no other program in this object sees — LISTEN knows the door exists and
 * CONNECT only ever looks outward — so this is the sensor that turns "something
 * is listening on 8200" into "postgres accepted 10.0.0.7:51344 on 8200".
 *
 * Why not the obvious hook. `security_socket_accept(sock, newsock)` is the LSM
 * chokepoint, stable across kernels, and already the attach target of two other
 * sensors here. Measured with a throwaway kprobe/kretprobe pair on the deployment
 * kernel (6.12.107+deb13-amd64), it cannot answer the question: the hook runs
 * BEFORE `sock->ops->accept()`, so the child carries no socket at all — 2021 of
 * 2021 entry calls and 2184 of 2184 return calls read `newsock->sk == NULL`. A
 * FLOW record from there would have no peer address, no port, no namespace: the
 * stable hook is the one with nothing to say. `inet_accept` is one layer down and
 * returns the truth. Its signature (vlen=3) and its presence in kallsyms were
 * verified on both kernels this stage was checked against, and it is non-
 * blacklisted (a kprobe attached and fired).
 *
 * Why a pair at all, when everything readable is readable at the return: the
 * kretprobe is handed only the return register and the task, never the arguments,
 * so the child pointer must be caught on the way in. The stash is a pointer
 * across a function boundary, which is the part of this design worth stating
 * plainly: `newsock` is allocated by the syscall wrapper before the call and
 * released by it afterwards, so it is live at the return for every observed
 * shape — including the -EAGAIN returns, where following the pointer yielded
 * `sk == NULL` (the probe's child-null counter tracked the -EAGAIN count exactly,
 * 32 and 32 at the end of the run) rather than a fault. The read is a bounded
 * probe-read (see the comment at the dereference), so a kernel that proved the
 * pointer wrong gets silence rather than a record — and that path was not
 * theoretical: the FIRST version of this program was rejected at load on the
 * deployment kernel, because it relocated through the stash's own struct instead of
 * through `struct socket`. `bpftool prog loadall` found it; LIVE_VALIDATION.md §18
 * step 1 is how to reproduce that check.
 *
 * What this CANNOT see, so the platform never infers it from a missing record:
 *   - UDP "flows". inet_accept is stream-only; a datagram socket has no accept.
 *     The transport byte from the record is what keeps the two apart downstream.
 *   - the close, and therefore duration or bytes. This is a transition sensor: it
 *     reports the moment a flow exists, and stage 15's pull path is what reports
 *     which flows still exist. Neither one alone is a connection table.
 *   - a socket accepted by a family other than inet, and an accept from a task
 *     that returned before we could drain — the entry probe stashes and the return
 *     probe deletes, always, in that order.
 */
SEC("kprobe/inet_accept")
int BPF_KPROBE(warden_on_accept_start, struct socket *sock, struct socket *newsock, int arg)
{
	if (!sensor_emitting(CFG_FLOW_EMIT))
		return 0; /* flow sensor muted: stash nothing, and the return half emits nothing */

	/* Filter on the LISTENER's family, not the child's: at entry the child has no
	 * socket yet (that is the whole reason for the pair). This is a correctness
	 * guard, not a cost saving — measured on the deployment host, 798 of 798 entry
	 * calls passed it, because `inet_accept` IS the inet accept op and a unix or
	 * netlink listener never reaches it (they have their own accept functions). So
	 * the claim "this filter avoids a map update per unix-socket handshake" would be
	 * false, and it is left out deliberately; what the check does is refuse to
	 * stash a child whose address bytes this program cannot interpret. */
	sa_family_t family = BPF_CORE_READ(sock, sk, __sk_common.skc_family);
	if (family != AF_INET && family != AF_INET6)
		return 0;

	struct warden_accept_stash st = { .newsock = newsock };
	__u64 key = bpf_get_current_pid_tgid();

	bpf_map_update_elem(&accept_pending, &key, &st, BPF_ANY);
	return 0;
}

SEC("kretprobe/inet_accept")
int BPF_KRETPROBE(warden_on_flow, long rc_in)
{
	__u64 key = bpf_get_current_pid_tgid();
	struct warden_accept_stash *st = bpf_map_lookup_elem(&accept_pending, &key);

	if (!st)
		return 0; /* entry half never stashed: muted, or not an inet accept */

	/* Copy and retire BEFORE any early return — the rule the dial's return probe
	 * runs on too: a drained map cannot later hand a recycled tid someone else's
	 * socket pointer. */
	struct warden_accept_stash taken = *st;

	bpf_map_delete_elem(&accept_pending, &key);

	if (!sensor_emitting(CFG_FLOW_EMIT))
		return 0;

	/* `(int)` for the same reason warden_on_connect_result truncates: the kretprobe
	 * hands back the whole 64-bit register and the deployment kernel zero-extends
	 * the errno there, so -EAGAIN arrives as 0xFFFFFF93. Only the comparison to
	 * zero matters here — a non-zero register is a non-zero int in either
	 * extension — and an accept that failed produced no flow, so it must produce
	 * no record. In the sampled production traffic on the deployment kernel that
	 * was 157 of 4008 inet_accept() returns (3.9%, all -EAGAIN). */
	if ((int)rc_in != 0)
		return 0;

	/* The child socket, read WITHOUT BPF_CORE_READ over the stash field.
	 *
	 * `BPF_CORE_READ(taken.newsock, sk)` does not load: the access-index builtin
	 * emits a relocation for the WHOLE chain, and its first link is
	 * `struct warden_accept_stash.newsock` — a type that exists only in this
	 * object, never in kernel BTF, so libbpf cannot resolve it and the kernel
	 * rejects the program with -EINVAL ("failed to resolve CO-RE relocation
	 * <byte_off> struct warden_accept_stash.newsock", measured on
	 * 6.12.107+deb13-amd64 with `bpftool prog loadall`). That is a load-time
	 * failure, not a missing field: the loader is fail-closed (N-14), so the whole
	 * agent would refuse to start over one relocation.
	 *
	 * The stash member is therefore taken as a plain 8-byte load — it is the
	 * program's own map value, no relocation needed — and only `struct socket.sk`,
	 * which IS a kernel type, is relocated, through bpf_core_read() so a bad
	 * pointer returns an error the probe can refuse rather than a fault. */
	struct socket *newsock = taken.newsock;
	struct sock *sk = NULL;

	if (bpf_core_read(&sk, sizeof(sk), &newsock->sk))
		return 0; /* the stashed pointer is not readable at the return: say nothing */

	if (!sk)
		return 0; /* accepted with no child: a shape this kernel did not produce */

	__u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);

	if (family != AF_INET && family != AF_INET6)
		return 0;

	/* The peer, in the byte order the kernel holds it: `skc_dport` is network
	 * order (unlike `skc_num`, which is already host order) and the address is
	 * copied verbatim so userspace's big-endian constructors read it right. Both
	 * were verified against a real loopback dial where the client knew its own
	 * source port — the record's port matched byte for byte. */
	__u32 peer_port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	__u16 proto = BPF_CORE_READ(sk, sk_protocol);
	__u32 local_port = BPF_CORE_READ(sk, __sk_common.skc_num);

	/* The namespace identity, by CO-RE: `bpf_get_netns_cookie()` is rejected for
	 * kprobe-type programs ("program of this type cannot use helper
	 * bpf_get_netns_cookie") and `struct net` has no `proc_inum` on this kernel,
	 * so `net->ns.inum` is the way to read it. This is the field that makes the
	 * sensor's extra reach legible: the kprobe is global, so accepts inside a
	 * container's netns are recorded here even though the /proc/net pull path
	 * reads only Warden's own namespace. Measured live on the deployment host
	 * with a counters-only copy of this program: the per-namespace counters of one
	 * run split 963 accepted flows over FIVE inodes — 753, 131, 56, 15, 8 — and the
	 * host's own (`/proc/self/ns/net` there: 4026531840, init_net) held only the
	 * 131, i.e. 86.4% of the accepts on that host happened on sockets whose
	 * namespace the pull path cannot enumerate. The counts are per-inode, not
	 * per-container: which inode belongs to which workload is a userspace mapping
	 * this sensor does not guess. Without this field, those flows would arrive as
	 * host flows no host process owns. */
	__u32 net_inum = BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);

	struct warden_event *e = warden_reserve_event(WARDEN_FLOW);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_FLOW;
	fill_actor(e);
	/* Same three fields a dial uses, so `dest` renders with the one formatter both
	 * the push and the pull path compare. Outcome bits stay 0 — an accepted flow
	 * is not a verdict about a SYN. */
	e->aux2 = warden_net_aux2(family, proto);
	e->aux = peer_port;
	e->target_pid = local_port;
	e->cap_old = net_inum;

	if (family == AF_INET) {
		__be32 be_addr = BPF_CORE_READ(sk, __sk_common.skc_daddr);

		__builtin_memcpy(e->daddr, &be_addr, sizeof(be_addr));
	} else { /* AF_INET6 */
		BPF_CORE_READ_INTO(&e->daddr, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8);
	}

	count_submit(WARDEN_FLOW);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ── network volume counters (N-05, stage 16b) ─────────────────────────────
 *
 * Not a sensor in the ring sense: nothing here reserves or submits. The fexit
 * programs add to a bounded hash of per-cgroup totals, and userspace reads the
 * totals on a timer. The reason is cost shape — see the long comment on `struct
 * warden_net_volume` in warden.h: an operator who wants byte volume cannot get it
 * from a lossy ring at 344 bytes per ~10-byte fact, and a map write on the data
 * path does not touch userspace at all.
 *
 * The hook set and each function's shape were MEASURED on the deployment kernel
 * (6.12.107+deb13-amd64), not taken from the design note that named them, and
 * the note was wrong in a way that would have failed the verifier: it described
 * `tcp_sendmsg` as taking the socket's `struct socket *`. BTF says
 * `int tcp_sendmsg(struct sock *sk, struct msghdr *msg, size_t size)`, and every
 * target takes `struct sock *` first:
 *   tcp_sendmsg       ret = bytes queued into the send buffer, or -errno
 *   tcp_cleanup_rbuf  void; arg `copied` = bytes handed to the reader
 *   udp_sendmsg       ret = bytes handed to the datagram path, or -errno
 *   udp_recvmsg       ret = bytes copied out of ONE datagram, or -errno
 *   udpv6_sendmsg     the AF_INET6 twin of udp_sendmsg (same proto op shape)
 *   udpv6_recvmsg     the AF_INET6 twin of udp_recvmsg (same proto op shape)
 * The first four were present in /sys/kernel/tracing/available_filter_functions
 * on the deployment kernel (the list that decides whether a trampoline can be
 * installed at all), and §24 of LIVE_VALIDATION.md recorded the two `udpv6_*`
 * names there too; all six are global in /proc/kallsyms. BTF records them with
 * `linkage=static`, which is not an obstacle — the attach is by BTF func id and
 * the ftrace location exists — but it is why "is it a real symbol" was not the
 * question worth answering, and "is it filter-able" was.
 *
 * WHAT IS NOT COVERED, so the reader can say it out loud instead of letting a
 * small number read as a measurement:
 *   - IPv6 datagrams bypassed BOTH original datagram hooks, which §23 measured
 *     rather than assumed: 102400 B sent and 95232 B received over `[::1]` produced
 *     no `net_volume` line in two independent runs, while the byte-for-byte IPv4
 *     twin produced `out 102400B/100 ops, in 95232B/93 ops`. This revision adds
 *     `fexit/udpv6_sendmsg` and `fexit/udpv6_recvmsg` to close that family gap.
 *     ATTACHMENT AND COUNTING OF THE NEW PROGRAMS ARE NOT ESTABLISHED by this
 *     source change: no privileged host test was run here, so the honest status is
 *     `IMPLEMENTED_NOT_VALIDATED_LIVE`, not "covered". Stream traffic had no such
 *     gap — 1 MiB over `tcp6` was counted both ways in §23, because
 *     `tcp_sendmsg`/`tcp_cleanup_rbuf` are address-family agnostic.
 *   - A `recvmsg` that PEEKs counts, and §23 measured how much: 1024 bytes
 *     delivered by peek-then-read were recorded as `in 2048B/2 ops`. Both ingress
 *     hooks use the same rule ("bytes copied to userspace by a receive call"); a
 *     poller that peeks at one datagram repeatedly inflates `bytes_in` accordingly.
 *   - Anything that does not pass through these six functions: retransmits
 *     (accounted lower, where the sk_buff is queued to the device), zero-copy
 *     readers, AF_PACKET capture, XDP redirect.
 *   - Wire bytes, and the gap runs in BOTH directions. IP/TCP headers and
 *     retransmitted segments are added below these functions and are not in the
 *     totals; a userspace TLS library's record framing is handed to sendmsg() as
 *     payload and so IS in them. A total is therefore neither an interface
 *     counter nor a count of plaintext — warden.h gives both inequalities.
 *   - Kernel TLS (kTLS) is NOT characterised by this build: whether its send
 *     path reaches an fexit on tcp_sendmsg depends on the in-kernel record layer
 *     calling the tcp path directly rather than through the proto op, and no
 *     measurement here settles it. This deployment does not enable kTLS, so the
 *     question is recorded rather than answered. UNVERIFIED.
 *   - Per-flow and per-pid attribution, rejected on identity grounds (key
 *     recycling with no close hook) rather than on cost — warden.h explains both
 *     rejections.
 */

/* Refuse to track more cgroups than the map holds, and say so in a counter
 * rather than in a smaller total. A hash map write can fail for two reasons at
 * this site — the map really is full, or another CPU inserted this same cgroup
 * between our lookup and our update — and only the first is a coverage loss, so
 * the bump path re-looks-up before charging. */
static __always_inline void net_volume_stat(__u32 slot)
{
	if (slot >= WARDEN_NETVOLUME_STATS)
		return;
	__u64 *n = bpf_map_lookup_elem(&net_volume_stats, &slot);
	if (n)
		__sync_fetch_and_add(n, 1);
}

/* A completed fexit invocation is an observation even when the emit gate is
 * off or the cgroup map is full. Counting it here, before either condition, is
 * what separates "the probe ran and saw traffic" from "a total happened to
 * land". The six slots follow VolumeHook::ALL in net_vol.rs. */
static __always_inline void net_volume_invoke(__u32 slot)
{
	net_volume_stat(slot);
}

/* UDP receive returns the copied byte count EXCEPT under MSG_TRUNC, where
 * Linux v6.12 returns the original datagram length (`ulen`). Charging that
 * value would claim more bytes were copied than the caller's buffer could
 * hold. Capping every positive return at `len` makes the invariant true on
 * every kernel that uses either convention, and costs one compare. */
static __always_inline __u64 net_volume_recv_bytes(int ret, size_t len)
{
	if (ret <= 0)
		return 0;
	__u64 charged = (__u64)ret;
	__u64 capacity = (__u64)len;
	return charged < capacity ? charged : capacity;
}

/* Add `bytes` to this cgroup's total for one direction and count the operation.
 *
 * `bytes` is what the kernel actually accepted, never what the caller asked for:
 * a send that returned -EPIPE moves 0 bytes but is still one operation, and the
 * pair (ops high, bytes flat) is itself the tell for a process hammering a
 * closed socket. A negative return is charged as zero bytes, never as a huge
 * unsigned number — `__u64` would turn -ECONNRESET into an astronomically large
 * total, which is the kind of bug a counter map is supposed to make impossible.
 *
 * The gate is `sensor_emitting`, which fails OPEN: a runtime_cfg array that was
 * never seeded lets the counting continue. For this sensor that is the right
 * direction — an unseeded gate means Warden forgot to say "off", and a volume
 * total that exists but was not asked for costs a map write, while a total that
 * is missing is a coverage hole nobody can see. */
static __always_inline void net_volume_bump(int egress, __u64 bytes)
{
	if (!sensor_emitting(CFG_NET_VOLUME_EMIT))
		return;

	__u64 cg = bpf_get_current_cgroup_id();
	struct warden_net_volume *v = bpf_map_lookup_elem(&net_volume, &cg);

	if (!v) {
		struct warden_net_volume fresh = {};

		fresh.last_ns = bpf_ktime_get_ns();
		/* Ignore the return: the re-lookup below is the only question that
		 * matters. Either our insert won, or another CPU on this same cgroup
		 * beat us and its zeroed entry is just as good as ours — in which
		 * case BPF_NOEXIST failed with -EEXIST and we must not read that as
		 * "the map is full". Only a lookup that still returns NULL means the
		 * cgroup could not be tracked at all. */
		bpf_map_update_elem(&net_volume, &cg, &fresh, BPF_NOEXIST);
		v = bpf_map_lookup_elem(&net_volume, &cg);
	}
	if (!v) {
		net_volume_stat(WARDEN_NETVOLUME_FULL);
		return;
	}

	if (egress) {
		__sync_fetch_and_add(&v->bytes_out, bytes);
		__sync_fetch_and_add(&v->ops_out, 1);
	} else {
		__sync_fetch_and_add(&v->bytes_in, bytes);
		__sync_fetch_and_add(&v->ops_in, 1);
	}
	/* A plain store, not an atomic add: two CPUs racing here produce either
	 * timestamp, and the reader only asks "is this cgroup still moving", for
	 * which any recent value is the right answer. */
	v->last_ns = bpf_ktime_get_ns();
	net_volume_stat(WARDEN_NETVOLUME_BUMP);
}

SEC("fexit/tcp_sendmsg")
int BPF_PROG(warden_vol_tcp_out, struct sock *sk, struct msghdr *msg, size_t size, int ret)
{
	net_volume_invoke(WARDEN_NETVOLUME_TCP_OUT);
	net_volume_bump(1, ret > 0 ? (__u64)ret : 0);
	return 0;
}

/* Ingress for a stream. `tcp_cleanup_rbuf` runs on the receive path once the
 * data has been copied out to the reader, and its `copied` argument is that
 * amount; this hook is deliberately the one Warden already knows exists as a
 * global symbol on this kernel. The guard on `copied` is ours, not a restating
 * of the kernel's: whatever the caller does, a completion that moved no bytes
 * adds no bytes here — but it still counts as an operation, because "was asked
 * and delivered nothing" is a fact about the path, not a measurement of zero. */
SEC("fexit/tcp_cleanup_rbuf")
int BPF_PROG(warden_vol_tcp_in, struct sock *sk, int copied)
{
	net_volume_invoke(WARDEN_NETVOLUME_TCP_IN);
	net_volume_bump(0, copied > 0 ? (__u64)copied : 0);
	return 0;
}

SEC("fexit/udp_sendmsg")
int BPF_PROG(warden_vol_udp_out, struct sock *sk, struct msghdr *msg, size_t len, int ret)
{
	net_volume_invoke(WARDEN_NETVOLUME_UDP_OUT);
	net_volume_bump(1, ret > 0 ? (__u64)ret : 0);
	return 0;
}

/* The third direction, and the reason `ops_in` is now a pair rather than a
 * stream-only count. Signature taken from the target kernel's own BTF: `struct
 * proto`'s `recvmsg` member is `int (*)(struct sock *, struct msghdr *, size_t,
 * int, int *)` (vmlinux.h:123350, generated from that kernel), and `udp_recvmsg`
 * is what the UDP proto assigns there — so five arguments plus the return value.
 * The older six-argument form (with `nonblock`) was folded away upstream; writing
 * this from memory of an older kernel is exactly the mistake §39 made about
 * `tcp_sendmsg`, so the type came from the host's BTF, not from recollection.
 *
 * `ret` is the bytes copied into the reader's userspace for ONE datagram, UNLESS
 * the caller passed MSG_TRUNC: Linux v6.12 then returns the original datagram
 * length. `net_volume_recv_bytes(ret, len)` caps the charge at the caller's
 * buffer size, so a truncated read adds `len`, not `ulen`. A 1 MiB `readv` over
 * a queue of small datagrams still produces one bump per `recvmsg(2)` — the
 * same "operations, not packets" rule as the send side, reached from the other
 * end.
 *
 * MSG_PEEK IS NOT FILTERED, and that costs something an operator should know:
 * `flags` is right here, so a peek could be skipped, but then datagram ingress
 * would be counted by a different rule than stream ingress (`tcp_cleanup_rbuf`
 * has no flags argument at all, so filtering there is not available). The
 * definition shipped is the one both ingress hooks can share — bytes copied to
 * userspace by a receive call, peek included, because the copy really happened —
 * and the consequence is stated instead of hidden: a poller that peeks at the
 * same datagram twenty times has had those bytes copied twenty times, and this
 * counter says twenty — and §23 measured exactly that shape: a 1024-byte
 * datagram peeked and then read landed as `in 2048B/2 ops`.
 *
 * ATTACHED AND COUNTED on the deployment kernel (§23, 2026-11-02): the verifier
 * accepted this five-argument fexit, `bpftool prog list` showed four `warden_vol_*`
 * programs at the time, and a known IPv4 datagram transfer produced
 * `out 102400B/100 ops, in 95232B/93 ops` for its cgroup — the §22 reading of the
 * same test was `in 0B/0 ops`. It never sees an IPv6 datagram: that family's
 * sockets call `udpv6_recvmsg`, which is why the v6 twin follows below. */
SEC("fexit/udp_recvmsg")
int BPF_PROG(warden_vol_udp_in, struct sock *sk, struct msghdr *msg, size_t len, int flags,
	     int *addr_len, int ret)
{
	net_volume_invoke(WARDEN_NETVOLUME_UDP_IN);
	net_volume_bump(0, net_volume_recv_bytes(ret, len));
	return 0;
}

/* Pre-5.19 Linux kernels (5.14 RHEL/Rocky 9, 5.15 Ubuntu 22.04) had a 6-arg
 * udp_recvmsg(struct sock *sk, struct msghdr *msg, size_t len, int noblock,
 * int flags, int *addr_len). Linux 5.19 folded `noblock` into `flags`.
 * Loader selects this variant via host BTF `vlen == 6` inspection. */
SEC("fexit/udp_recvmsg")
int BPF_PROG(warden_vol_udp_in_legacy, struct sock *sk, struct msghdr *msg, size_t len,
	     int noblock, int flags, int *addr_len, int ret)
{
	net_volume_invoke(WARDEN_NETVOLUME_UDP_IN);
	net_volume_bump(0, net_volume_recv_bytes(ret, len));
	return 0;
}

/* IPv6 datagram egress. §23 measured that an AF_INET6 datagram socket dispatches
 * through `udpv6_sendmsg`, not `udp_sendmsg`, and §24 confirmed the function is in
 * the kernel's ftrace attach list. The arguments restate the `struct proto::sendmsg`
 * prototype pinned in net_volume_abi.rs, the same shape as `udp_sendmsg`; the
 * verifier, not this comment, is the final authority on the deployed kernel.
 *
 * Same accounting rule as the v4 twin: `ret` is what the kernel accepted as this
 * call's payload, a negative return is charged as zero bytes but still one op,
 * and no event record is submitted. */
SEC("fexit/udpv6_sendmsg")
int BPF_PROG(warden_vol_udp6_out, struct sock *sk, struct msghdr *msg, size_t len, int ret)
{
	net_volume_invoke(WARDEN_NETVOLUME_UDP6_OUT);
	net_volume_bump(1, ret > 0 ? (__u64)ret : 0);
	return 0;
}

/* IPv6-socket-path datagram ingress. Same five-argument `struct proto::recvmsg`
 * shape as `udp_recvmsg` above, and the same rule: positive `ret` is capped at
 * `len` (MSG_TRUNC returns `ulen`), MSG_PEEK is deliberately not filtered (see
 * the v4 comment), and a completion that moved no bytes still counts as an
 * operation. An AF_INET6 socket may receive an IPv4-mapped datagram and this
 * hook cannot see skb->protocol at this point, so the honest claim is
 * IPv6-socket-path accounting, not pure IPv6 wire traffic.
 *
 * STATUS: IMPLEMENTED, NOT LIVE-VALIDATED. This build adds the program; it does
 * not add a measurement. A privileged lab run must confirm the verifier accepts
 * it, the hook attaches, and a known `[::1]` datagram lands in `net_volume`
 * before anyone calls this path "covered". */
SEC("fexit/udpv6_recvmsg")
int BPF_PROG(warden_vol_udp6_in, struct sock *sk, struct msghdr *msg, size_t len, int flags,
	     int *addr_len, int ret)
{
	net_volume_invoke(WARDEN_NETVOLUME_UDP6_IN);
	net_volume_bump(0, net_volume_recv_bytes(ret, len));
	return 0;
}

/* Pre-5.19 Linux kernels (5.14, 5.15) 6-arg udpv6_recvmsg with `int noblock`.
 * Loader selects this variant via host BTF `vlen == 6` inspection. */
SEC("fexit/udpv6_recvmsg")
int BPF_PROG(warden_vol_udp6_in_legacy, struct sock *sk, struct msghdr *msg, size_t len,
	     int noblock, int flags, int *addr_len, int ret)
{
	net_volume_invoke(WARDEN_NETVOLUME_UDP6_IN);
	net_volume_bump(0, net_volume_recv_bytes(ret, len));
	return 0;
}

/* ── 5. commit_creds: the privilege-escalation tripwire (T5) ─────────────── */
/*
 * commit_creds(struct cred *new) is the single chokepoint every credential
 * change flows through — setuid, capset, a successful sudo, or an exploit that
 * overwrote a task's creds all land here to install `new` onto `current`. At the
 * probe entry the swap has not happened yet, so `current->real_cred` still holds
 * the OLD credentials and `new` holds what is about to take effect. Comparing the
 * two is how we catch "this task just became root" or "this task just gained
 * capabilities it didn't have."
 *
 * We emit only on a genuine RAISE — euid crossing to 0, or new effective caps —
 * never on a drop (root shedding privilege is normal and safe). Like connect,
 * there is no protected-set filter: the actor IS the subject, and every
 * privilege gain on the box is worth surfacing; userspace attributes it.
 */
/*
 * Cross-kernel reader for `cred->cap_effective` across Linux < 6.3 and >= 6.3.
 *
 * Linux < 6.3 (5.14, 5.15, 6.1) defined:
 *     typedef struct kernel_cap_struct { __u32 cap[2]; } kernel_cap_t;
 * Linux >= 6.3 (commit f122a08b197d) replaced it with:
 *     typedef struct { u64 val; } kernel_cap_t;
 *
 * Referencing `.val` in CO-RE fails relocation on < 6.3 kernels. Instead, we
 * relocate ONLY `struct cred::cap_effective` (whose field name and 8-byte size
 * are invariant across all kernels) via `__builtin_preserve_access_index` and
 * read the raw 8 bytes. On little-endian targets (x86_64/arm64 LE), `{cap[0],
 * cap[1]}` has the identical bit layout to `u64 val`.
 */
static __always_inline __u64 read_cap_effective(const struct cred *cred)
{
	__u64 val = 0;
	if (!cred)
		return 0;
	const void *ptr = __builtin_preserve_access_index(&cred->cap_effective);
	bpf_probe_read_kernel(&val, sizeof(val), ptr);
	return val;
}

static __always_inline __u64 read_cap_field(const void *ptr)
{
	__u64 val = 0;
	if (!ptr)
		return 0;
	bpf_probe_read_kernel(&val, sizeof(val), ptr);
	return val;
}

static __always_inline void read_all_caps(const struct cred *cred, __u64 out[5])
{
	if (!cred) {
		out[0] = out[1] = out[2] = out[3] = out[4] = 0;
		return;
	}
	out[0] = read_cap_field(__builtin_preserve_access_index(&cred->cap_effective));
	out[1] = read_cap_field(__builtin_preserve_access_index(&cred->cap_permitted));
	out[2] = read_cap_field(__builtin_preserve_access_index(&cred->cap_inheritable));
	out[3] = read_cap_field(__builtin_preserve_access_index(&cred->cap_bset));
	out[4] = read_cap_field(__builtin_preserve_access_index(&cred->cap_ambient));
}

/* Branchless `a != b` return: 1 when the two values differ, 0 otherwise.
 *
 * The credential-change mask below has twelve transitions. Written as
 * `if (a != b) mask |= bit;` the verifier explores every branch and tracks a
 * distinct scalar mask on each path (2^12 states), and the inlined event
 * emission that follows multiplies them past the 6.1 verifier's 1M
 * processed-instruction limit. Computing each indicator arithmetically keeps
 * the mask a single verifier state while preserving the exact mask bits. */
static __always_inline __u32 values_differ(__u64 a, __u64 b)
{
	__u64 d = a ^ b;
	__u64 t = d | (0ULL - d);
	/* Keep the sign-bit test as arithmetic: without the barrier LLVM folds
	 * `(d | -d) >> 63` back into a conditional branch, recreating the very
	 * state explosion this helper exists to avoid. */
	asm volatile("" : "+r"(t));
	return (__u32)(t >> 63);
}

/* Branchless `a == b` return: 1 when the two values are equal, 0 otherwise.
 * Used where a transition must prove the *new* value is a specific sentinel
 * (uid 0, init_user_ns) rather than merely different from the old value. */
static __always_inline __u32 values_equal(__u64 a, __u64 b)
{
	return 1u - values_differ(a, b);
}

static __always_inline int do_warden_on_commit_creds(struct cred *new)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();

	/* Old credentials: current->real_cred, still in place at probe entry. */
	const struct cred *old_cred = BPF_CORE_READ(task, real_cred);
	__u32 old_uid   = BPF_CORE_READ(old_cred, uid.val);
	__u32 old_euid  = BPF_CORE_READ(old_cred, euid.val);
	__u32 old_suid  = BPF_CORE_READ(old_cred, suid.val);
	__u32 old_fsuid = BPF_CORE_READ(old_cred, fsuid.val);
	__u32 old_gid   = BPF_CORE_READ(old_cred, gid.val);
	__u32 old_egid  = BPF_CORE_READ(old_cred, egid.val);
	__u32 old_sgid  = BPF_CORE_READ(old_cred, sgid.val);
	__u32 old_fsgid = BPF_CORE_READ(old_cred, fsgid.val);
	__u64 cap_old      = read_cap_effective(old_cred);
	__u64 cap_perm_old = read_cap_field(__builtin_preserve_access_index(&old_cred->cap_permitted));
	__u64 cap_amb_old  = read_cap_field(__builtin_preserve_access_index(&old_cred->cap_ambient));
	__u32 old_user_ns = BPF_CORE_READ(old_cred, user_ns, ns.inum);

	/* New credentials about to be committed. */
	__u32 new_uid   = BPF_CORE_READ(new, uid.val);
	__u32 new_euid  = BPF_CORE_READ(new, euid.val);
	__u32 new_suid  = BPF_CORE_READ(new, suid.val);
	__u32 new_fsuid = BPF_CORE_READ(new, fsuid.val);
	__u32 new_gid   = BPF_CORE_READ(new, gid.val);
	__u32 new_egid  = BPF_CORE_READ(new, egid.val);
	__u32 new_sgid  = BPF_CORE_READ(new, sgid.val);
	__u32 new_fsgid = BPF_CORE_READ(new, fsgid.val);
	__u64 cap_new      = read_cap_effective(new);
	__u64 cap_perm_new = read_cap_field(__builtin_preserve_access_index(&new->cap_permitted));
	__u64 cap_amb_new  = read_cap_field(__builtin_preserve_access_index(&new->cap_ambient));
	__u32 new_user_ns = BPF_CORE_READ(new, user_ns, ns.inum);
	__u32 user_ns_changed = values_differ(old_user_ns, new_user_ns);

	/* W8-M02: Emit verified before/after WARDEN_CRED_STATE when enabled and any
	 * credential field actually transitioned. */
	if (sensor_emitting(CFG_CRED_STATE_EMIT)) {
		__u64 old_caps[5], new_caps[5];
		read_all_caps(old_cred, old_caps);
		read_all_caps(new, new_caps);
		__u32 old_sbits = BPF_CORE_READ(old_cred, securebits);
		__u32 new_sbits = BPF_CORE_READ(new, securebits);
		__u32 old_nsupp = BPF_CORE_READ(old_cred, group_info, ngroups);
		__u32 new_nsupp = BPF_CORE_READ(new, group_info, ngroups);
		__u64 caps_diff = (old_caps[0] ^ new_caps[0]) |
				  (old_caps[1] ^ new_caps[1]) |
				  (old_caps[2] ^ new_caps[2]) |
				  (old_caps[3] ^ new_caps[3]) |
				  (old_caps[4] ^ new_caps[4]);
		__u32 mask = values_differ(old_uid, new_uid) * WARDEN_CRED_CHANGE_UID
			   | values_differ(old_gid, new_gid) * WARDEN_CRED_CHANGE_GID
			   | values_differ(old_euid, new_euid) * WARDEN_CRED_CHANGE_EUID
			   | values_differ(old_suid, new_suid) * WARDEN_CRED_CHANGE_SUID
			   | values_differ(old_fsuid, new_fsuid) * WARDEN_CRED_CHANGE_FSUID
			   | values_differ(old_egid, new_egid) * WARDEN_CRED_CHANGE_EGID
			   | values_differ(old_sgid, new_sgid) * WARDEN_CRED_CHANGE_SGID
			   | values_differ(old_fsgid, new_fsgid) * WARDEN_CRED_CHANGE_FSGID
			   | values_differ(caps_diff, 0) * WARDEN_CRED_CHANGE_CAPS
			   | values_differ(old_sbits, new_sbits) * WARDEN_CRED_CHANGE_SECUREBITS
			   | user_ns_changed * WARDEN_CRED_CHANGE_NS
			   | values_differ(old_nsupp, new_nsupp) * WARDEN_CRED_CHANGE_NSUPP;

		if (mask != 0) {
			struct warden_event *cs = warden_reserve_event(WARDEN_CRED_STATE);
			if (cs) {
				__builtin_memset(cs, 0, sizeof(*cs));
				cs->kind = WARDEN_CRED_STATE;
				fill_actor(cs);
				fill_exe_inode(cs, false);
				struct warden_cred_snapshot *snap =
					(struct warden_cred_snapshot *)cs->filename;
				snap->version = WARDEN_CRED_SNAPSHOT_VERSION;
				snap->change_mask = mask;
				snap->old_uid = old_uid;
				snap->old_euid = old_euid;
				snap->old_suid = old_suid;
				snap->old_fsuid = old_fsuid;
				snap->new_uid = new_uid;
				snap->new_euid = new_euid;
				snap->new_suid = new_suid;
				snap->new_fsuid = new_fsuid;
				snap->old_gid = old_gid;
				snap->old_egid = old_egid;
				snap->old_sgid = old_sgid;
				snap->old_fsgid = old_fsgid;
				snap->new_gid = new_gid;
				snap->new_egid = new_egid;
				snap->new_sgid = new_sgid;
				snap->new_fsgid = new_fsgid;
				__builtin_memcpy(snap->old_caps, old_caps, sizeof(old_caps));
				__builtin_memcpy(snap->new_caps, new_caps, sizeof(new_caps));
				snap->old_securebits = old_sbits;
				snap->new_securebits = new_sbits;
				snap->old_nsupp = old_nsupp;
				snap->new_nsupp = new_nsupp;
				snap->user_ns_inum = (__u64)new_user_ns;
				snap->parent_user_ns_inum = (__u64)old_user_ns;
				snap->thread_id = cs->actor_tid;
				count_submit(WARDEN_CRED_STATE);
				bpf_ringbuf_submit(cs, 0);
			}
		}
	}

	/* RC7-185: Emit WARDEN_CREDS on privilege escalation OR cross-userns escape
	 * back into the initial user namespace (`WARDEN_PROC_INIT_USER_NS_INO`), even
	 * when UID and capabilities appear unchanged (0 -> 0 `init_cred` commit). */
	__u32 to_init_userns = user_ns_changed *
		values_equal(new_user_ns, WARDEN_PROC_INIT_USER_NS_INO);
	/* A transition to root is old != 0 AND new == 0. Using values_differ for
	 * the new value inverted both halves: it reported non-root transitions
	 * (new != 0 and old != 0) as root escalation and suppressed 1000 -> 0. */
	__u32 became_root = values_equal(new_euid, 0) * values_differ(old_euid, 0)
			  | values_equal(new_fsuid, 0) * values_differ(old_fsuid, 0)
			  | values_equal(new_uid, 0) * values_differ(old_uid, 0)
			  | values_equal(new_suid, 0) * values_differ(old_suid, 0);
	__u64 gained_caps_mask = (cap_new & ~cap_old) |
				 (cap_perm_new & ~cap_perm_old) |
				 (cap_amb_new & ~cap_amb_old);
	__u32 gained_caps = values_differ(gained_caps_mask, 0);
	if (became_root == 0 && gained_caps == 0 && to_init_userns == 0)
		return 0;

	struct warden_event *e = warden_reserve_event(WARDEN_CREDS);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_CREDS;
	fill_actor(e);
	fill_exe_inode(e, false);
	e->aux     = new_euid;   /* new euid */
	e->aux2    = old_euid;   /* old euid */
	e->cap_old = cap_old;
	e->cap_new = cap_new;
	/* W8-M03 / RC7-185 / R24-T1-01: low 2 bits = user_ns transition (2 = init_user_ns
	 * escape, 1 = sandbox unshare, 0 = same user_ns); upper bits flag any-ID-to-root
	 * (uid/suid/fsuid/euid) and non-effective (permitted/ambient) capability gains. */
	__u32 cred_flags = to_init_userns * 2u + (1u - to_init_userns) * user_ns_changed;
	if (became_root)
		cred_flags |= WARDEN_CREDS_F_ANY_ID_TO_ROOT;
	if (((cap_perm_new & ~cap_perm_old) | (cap_amb_new & ~cap_amb_old)) != 0)
		cred_flags |= WARDEN_CREDS_F_NON_EFF_CAP_GAIN;
	e->target_pid = cred_flags;

	count_submit(WARDEN_CREDS);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("kprobe/commit_creds")
int BPF_KPROBE(warden_on_commit_creds, struct cred *new)
{
	return do_warden_on_commit_creds(new);
}

SEC("fentry/commit_creds")
int BPF_PROG(warden_on_commit_creds_fentry, struct cred *new)
{
	return do_warden_on_commit_creds(new);
}

/* ── 6. module_load: the rootkit / LKM-implant tripwire (T6) ─────────────── */
/*
 * tp/module/module_load fires after a kernel module is successfully loaded,
 * whichever path brought it in (init_module / finit_module / request_module).
 * A loaded module runs in ring 0 with total authority — the classic rootkit
 * vector — so on a locked-down production host, where the module set is fixed
 * at boot, ANY runtime load is worth surfacing. We record the module name and
 * the kernel's taint flags and, exactly like exec/connect/creds, leave the
 * verdict (is THIS module expected?) to userspace's allowlist. The kernel side
 * stays a dumb recorder.
 *
 * The module name lives in the tracepoint's __data area at the offset packed
 * into the low 16 bits of __data_loc_name, same shape as exec's filename.
 */
SEC("tp/module/module_load")
int warden_on_module_load(struct trace_event_raw_module_load *ctx)
{
	if (!sensor_emitting(CFG_MODULE_EMIT))
		return 0;

	struct warden_event *e = warden_reserve_event(WARDEN_MODULE);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_MODULE;
	fill_actor(e);
	fill_exe_inode(e, false);
	e->aux = ctx->taints; /* kernel taint flags carried by this module */

	unsigned short off = ctx->__data_loc_name & 0xFFFF;
	if (off >= sizeof(*ctx)) {
		bpf_probe_read_kernel_str(&e->filename, sizeof(e->filename),
					  (void *)ctx + off);
	}

	count_submit(WARDEN_MODULE);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ── 7. file rename/unlink: the ransomware / tamper tripwire (T2/T9) ──────── */
/*
 * Ransomware, whatever else it does, has to commit its work to disk, and it does
 * that through one of two LSM chokepoints: it renames the ciphertext over the
 * victim file (…/report.docx → …/report.docx.locked), or it unlinks the original
 * after writing an encrypted copy. Both flow through security_inode_rename /
 * security_inode_unlink regardless of which syscall or libc wrapper was used, so
 * hooking here — rather than the far hotter per-write path — catches the
 * destructive step cheaply. We also catch a targeted tamper: an unlink/rename of
 * a file an operator marked sensitive (a keystore, an audit log).
 *
 * As everywhere, the kernel stays a dumb recorder: it captures the affected leaf
 * name and which op it was, and leaves every verdict — is this a ransom
 * extension? a sensitive path? a burst? — to userspace. The dentry's d_name is
 * the leaf only; the LSM hook doesn't hand us a cheap full path, and the leaf
 * carries the two signals we need (the new extension on a rename, the identity of
 * the removed file on an unlink).
 *
 * security_inode_rename(struct inode *old_dir, struct dentry *old_dentry,
 *                       struct inode *new_dir, struct dentry *new_dentry, ...)
 * The NEW name is the tell (the attacker chose it), so we read new_dentry.
 */
/*
 * Pack a fixed, verifier-unrolled 4-level dentry path ladder (leaf + 3 nearest
 * ancestors, each in a WARDEN_SVC_SLOT-byte cell of e->filename[]). Shared by
 * inode_create, inode_rename (destination new_dentry), and inode_unlink so
 * userspace receives directory context for multi-dir ransomware fan-out,
 * canary matching, and rename-into-persistence detection without any BPF loop.
 */
static __always_inline void fill_dentry_ladder(struct warden_event *e,
					       struct dentry *dentry)
{
	struct dentry *d0 = dentry;
	struct dentry *d1 = BPF_CORE_READ(d0, d_parent);
	struct dentry *d2 = BPF_CORE_READ(d1, d_parent);
	struct dentry *d3 = BPF_CORE_READ(d2, d_parent);

	const unsigned char *n0 = BPF_CORE_READ(d0, d_name.name);
	const unsigned char *n1 = BPF_CORE_READ(d1, d_name.name);
	const unsigned char *n2 = BPF_CORE_READ(d2, d_name.name);
	const unsigned char *n3 = BPF_CORE_READ(d3, d_name.name);

	bpf_probe_read_kernel_str(&e->filename[0 * WARDEN_SVC_SLOT], WARDEN_SVC_SLOT, n0);
	bpf_probe_read_kernel_str(&e->filename[1 * WARDEN_SVC_SLOT], WARDEN_SVC_SLOT, n1);
	bpf_probe_read_kernel_str(&e->filename[2 * WARDEN_SVC_SLOT], WARDEN_SVC_SLOT, n2);
	bpf_probe_read_kernel_str(&e->filename[3 * WARDEN_SVC_SLOT], WARDEN_SVC_SLOT, n3);
}

static __always_inline int do_warden_on_inode_rename(struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir, struct dentry *new_dentry)
{
	if (!sensor_emitting(CFG_FILE_EMIT))
		return 0;

	struct warden_event *e = warden_reserve_event(WARDEN_FILE);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_FILE;
	fill_actor(e);
	e->aux = WARDEN_FILE_RENAME;
	fill_dentry_inode(e, old_dentry);
	fill_dentry_ladder(e, new_dentry);

	count_submit(WARDEN_FILE);
	bpf_ringbuf_submit(e, 0);

	/* RASA-036 + C16B-02: Always emit the old_dentry path on rename (both
	 * non-overwriting renames where new_ino == NULL and RENAME_EXCHANGE/overwrites)
	 * so watch_names, Cloud/AI secrets, and web-tier files moved aside are never blinded. */
	struct inode *old_ino = BPF_CORE_READ(old_dentry, d_inode);
	struct inode *new_ino = BPF_CORE_READ(new_dentry, d_inode);
	if (old_ino && old_ino != new_ino) {
		struct warden_event *e2 = warden_reserve_event(WARDEN_FILE);
		if (e2) {
			__builtin_memset(e2, 0, sizeof(*e2));
			e2->kind = WARDEN_FILE;
			fill_actor(e2);
			e2->aux = WARDEN_FILE_RENAME | WARDEN_FILE_F_SRC_PATH;
			fill_dentry_inode(e2, new_ino ? new_dentry : old_dentry);
			fill_dentry_ladder(e2, old_dentry);
			count_submit(WARDEN_FILE);
			bpf_ringbuf_submit(e2, 0);
		}
	}
	return 0;
}

SEC("kprobe/security_inode_rename")
int BPF_KPROBE(warden_on_inode_rename, struct inode *old_dir, struct dentry *old_dentry,
	       struct inode *new_dir, struct dentry *new_dentry)
{
	return do_warden_on_inode_rename(old_dir, old_dentry, new_dir, new_dentry);
}

SEC("fentry/security_inode_rename")
int BPF_PROG(warden_on_inode_rename_fentry, struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir, struct dentry *new_dentry)
{
	return do_warden_on_inode_rename(old_dir, old_dentry, new_dir, new_dentry);
}

/*
 * security_inode_unlink(struct inode *dir, struct dentry *dentry)
 * The removed file's name and parent ladder are what matter — that's the victim.
 */
static __always_inline int do_warden_on_inode_unlink(struct inode *dir, struct dentry *dentry)
{
	if (!sensor_emitting(CFG_FILE_EMIT))
		return 0;

	struct warden_event *e = warden_reserve_event(WARDEN_FILE);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_FILE;
	fill_actor(e);
	e->aux = WARDEN_FILE_UNLINK;
	fill_dentry_inode(e, dentry);
	fill_dentry_ladder(e, dentry);

	count_submit(WARDEN_FILE);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("kprobe/security_inode_unlink")
int BPF_KPROBE(warden_on_inode_unlink, struct inode *dir, struct dentry *dentry)
{
	return do_warden_on_inode_unlink(dir, dentry);
}

SEC("fentry/security_inode_unlink")
int BPF_PROG(warden_on_inode_unlink_fentry, struct inode *dir, struct dentry *dentry)
{
	return do_warden_on_inode_unlink(dir, dentry);
}

/* ── 9. inode create: the persistence / boot-survival tripwire (T3) ───────── */
/*
 * Every durable foothold an attacker plants — a rogue systemd unit, a cron
 * entry, an XDG autostart .desktop, an init.d script, an ld.so.preload, an
 * extra key in authorized_keys — is ultimately a FILE that appears in a
 * well-known persistence directory. security_inode_create is the LSM chokepoint
 * every fresh regular file passes through (open(O_CREAT), creat, mknod of a
 * regular file), whatever syscall or tool created it, so hooking here catches
 * the drop itself rather than chasing each tool.
 *
 * The verdict — is THIS directory a persistence location, is THIS file
 * sanctioned? — is entirely userspace's, exactly like every sibling sensor. But
 * that verdict needs directory context, and the LSM hands us only the leaf
 * dentry. Rather than reconstruct a variable-length absolute path in the kernel
 * (a bounded d_parent loop the verifier merely tolerates), we capture a FIXED
 * ladder: the created leaf plus its three nearest ancestor directory names, one
 * per WARDEN_SVC_SLOT-byte cell of filename[]. That is a handful of
 * constant-offset CO-RE reads — no loop at all — and three ancestors is enough
 * depth to recognise every persistence dir that matters (…/systemd/system/x,
 * …/cron.d/x, …/autostart/x). Userspace joins the non-empty cells leaf-last.
 *
 * security_inode_create(struct inode *dir, struct dentry *dentry, umode_t mode)
 * `dentry` is the new leaf; dir is its parent inode (we walk d_parent for names).
 */
static __always_inline int do_warden_on_inode_create(struct inode *dir, struct dentry *dentry, umode_t mode)
{
	if (!sensor_emitting(CFG_SERVICE_EMIT))
		return 0;

	struct warden_event *e = warden_reserve_event(WARDEN_SERVICE);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_SERVICE;
	fill_actor(e);
	e->aux = WARDEN_SERVICE_CREATE;

	fill_dentry_ladder(e, dentry);

	count_submit(WARDEN_SERVICE);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("kprobe/security_inode_create")
int BPF_KPROBE(warden_on_inode_create, struct inode *dir, struct dentry *dentry, umode_t mode)
{
	return do_warden_on_inode_create(dir, dentry, mode);
}

SEC("fentry/security_inode_create")
int BPF_PROG(warden_on_inode_create_fentry, struct inode *dir, struct dentry *dentry, umode_t mode)
{
	return do_warden_on_inode_create(dir, dentry, mode);
}

/* W8-M05: Hardlink / O_TMPFILE materialization into a persistence directory. */
SEC("kprobe/security_inode_link")
int BPF_KPROBE(warden_on_inode_link, struct dentry *old_dentry, struct inode *dir,
	       struct dentry *new_dentry)
{
	if (!sensor_emitting(CFG_SERVICE_EMIT))
		return 0;

	struct warden_event *e = warden_reserve_event(WARDEN_SERVICE);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_SERVICE;
	fill_actor(e);
	e->aux = WARDEN_SERVICE_LINK;
	fill_dentry_ladder(e, new_dentry);

	count_submit(WARDEN_SERVICE);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* W8-M05: Symlink planted inside a persistence directory (e.g. systemd wants/). */
SEC("kprobe/security_inode_symlink")
int BPF_KPROBE(warden_on_inode_symlink, struct inode *dir, struct dentry *dentry,
	       const char *old_name)
{
	if (!sensor_emitting(CFG_SERVICE_EMIT))
		return 0;

	struct warden_event *e = warden_reserve_event(WARDEN_SERVICE);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_SERVICE;
	fill_actor(e);
	e->aux = WARDEN_SERVICE_SYMLINK;
	fill_dentry_ladder(e, dentry);

	count_submit(WARDEN_SERVICE);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ── 10. socket listen: the bind-shell / backdoor-listener tripwire (T4) ───── */
/*
 * A reverse shell dials out (sensor 4 catches that); a *bind* shell does the
 * opposite — it opens a port and waits for the attacker to connect in. Whatever
 * the implant (a netcat listener, a planted sshd on an odd port, a webshell's
 * helper), it must put a socket into the LISTEN state, and every listen(2) flows
 * through security_socket_listen. Hooking listen rather than bind is deliberate:
 * a bind with no listen is ordinary client-socket source-port selection and pure
 * noise, whereas entering LISTEN is exactly the backdoor behaviour, and by the
 * time this LSM hook fires an explicit bind() has already populated the local
 * address/port we want to report.
 *
 * security_socket_listen(struct socket *sock, int backlog)
 * We read the bound local endpoint off the sock_common and, as everywhere, leave
 * the verdict — is THIS listener sanctioned? — to userspace's allowlist.
 */
SEC("kprobe/security_socket_listen")
int BPF_KPROBE(warden_on_listen, struct socket *sock, int backlog)
{
	if (!sensor_emitting(CFG_LISTEN_EMIT))
		return 0;

	struct sock *sk = BPF_CORE_READ(sock, sk);
	if (!sk)
		return 0;

	/* Only inet listeners expose a routable service; unix/netlink listeners are
	 * local plumbing. Read the family first and bail cheaply on the rest. */
	__u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family != AF_INET && family != AF_INET6)
		return 0;

	/* `listen(2)` means SOCK_STREAM, so this is TCP in practice — and it is still
	 * read from the socket rather than hardcoded: the record should say what the
	 * kernel holds, not what the syscall's contract implies. */
	__u16 proto = BPF_CORE_READ(sk, sk_protocol);

	struct warden_event *e = warden_reserve_event(WARDEN_LISTEN);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_LISTEN;
	fill_actor(e);
	e->aux2 = warden_net_aux2(family, proto);
	/* skc_num is the local bound port already in host byte order (0 only in the
	 * rare autobind-at-listen case a real bind-shell never uses). */
	e->aux = BPF_CORE_READ(sk, __sk_common.skc_num);

	if (family == AF_INET) {
		__be32 be_addr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
		__builtin_memcpy(e->daddr, &be_addr, sizeof(be_addr));
	} else { /* AF_INET6 */
		BPF_CORE_READ_INTO(&e->daddr, sk,
				   __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
	}

	count_submit(WARDEN_LISTEN);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ── 11. bpf prog load: the eBPF-rootkit / stealth-hook tripwire (T6) ──────── */
/*
 * eBPF is now itself an implant vector: a program loaded into the kernel can
 * hide processes, tamper with syscall returns, sniff traffic, and mask its own
 * presence — all in ring 0, and all without a kernel module (so sensor 6 never
 * sees it). Every load flows through the bpf(2) syscall and its LSM gate
 * security_bpf. On a locked-down host the set of legitimate BPF loaders is tiny
 * and known, so surfacing each PROG_LOAD (with the loader attributed by
 * userspace) turns "someone just installed in-kernel code" into an event.
 *
 * Warden loads its own programs at startup BEFORE this probe is attached, so it
 * never trips itself; a later self-load would be attributed to comm="warden" and
 * can be allowlisted like any other loader.
 *
 * security_bpf(int cmd, union bpf_attr *attr, unsigned int size)
 * Only BPF_PROG_LOAD installs new code; map ops (lookup/update/…) are ordinary
 * and far too hot to surface, so we bail on them before the ring buffer.
 *
 * We also read attr->prog_type (the kind of program being loaded) into aux2, so
 * userspace can tell a stealth-capable implant (kprobe / tracepoint / xdp / lsm)
 * apart from the benign resource filters the init system loads all the time
 * (cgroup_skb / cgroup_device …). Distinguishing THOSE from a rootkit is the
 * whole point of the sensor — a bare "someone loaded a BPF program" fires on
 * every systemd service start. attr is the kernel-side copy the bpf(2) syscall
 * already populated, so a kernel read is correct.
 */
SEC("kprobe/security_bpf")
int BPF_KPROBE(warden_on_bpf, int cmd, union bpf_attr *attr)
{
	if (!sensor_emitting(CFG_BPF_EMIT))
		return 0;

	/* RASA-038 + W8-HI-01: Monitor program loads, link/program attach/update/detach,
	 * AND map access/mutation commands (excluding Warden's own agent TGID for map ops). */
	bool is_map_op = (cmd == BPF_MAP_GET_FD_BY_ID || cmd == BPF_MAP_UPDATE_ELEM ||
			  cmd == BPF_MAP_DELETE_ELEM || cmd == BPF_MAP_UPDATE_BATCH ||
			  cmd == BPF_MAP_DELETE_BATCH);
	if (is_map_op) {
		__u32 self_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
		__u32 agent_tgid = agent_self_tgid();
		if (agent_tgid != 0 && self_tgid == agent_tgid)
			return 0;
		if (cmd == BPF_MAP_GET_FD_BY_ID) {
			__u32 map_id = BPF_CORE_READ(attr, map_id);
			if (!bpf_map_lookup_elem(&warden_owned_maps, &map_id))
				return 0;
		} else {
			/* R44-T1-03: Resolve map_fd via current->files->fdt->fd[ufd] so
			 * non-LSM kernels still observe foreign map mutations on held/pinned
			 * Warden map FDs instead of silently returning 0. */
			__u32 map_fd = (cmd == BPF_MAP_UPDATE_BATCH || cmd == BPF_MAP_DELETE_BATCH)
				? BPF_CORE_READ(attr, batch.map_fd)
				: BPF_CORE_READ(attr, map_fd);
			struct task_struct *task = bpf_get_current_task_btf();
			struct files_struct *files = task ? BPF_CORE_READ(task, files) : NULL;
			struct fdtable *fdt = files ? BPF_CORE_READ(files, fdt) : NULL;
			__u32 max_fds = fdt ? BPF_CORE_READ(fdt, max_fds) : 0;
			struct file **fds = fdt ? BPF_CORE_READ(fdt, fd) : NULL;
			if (!fds || map_fd >= max_fds)
				return 0;
			struct file *f = NULL;
			if (bpf_probe_read_kernel(&f, sizeof(f), &fds[map_fd]) < 0 || !f)
				return 0;
			struct bpf_map *owned_map = (struct bpf_map *)BPF_CORE_READ(f, private_data);
			if (!owned_map)
				return 0;
			__u32 map_id = BPF_CORE_READ(owned_map, id);
			if (!bpf_map_lookup_elem(&warden_owned_maps, &map_id))
				return 0;
		}
	} else if (cmd != BPF_PROG_LOAD && cmd != BPF_LINK_CREATE &&
	    cmd != BPF_LINK_UPDATE && cmd != BPF_LINK_DETACH &&
	    cmd != BPF_PROG_ATTACH && cmd != BPF_PROG_DETACH) {
		return 0;
	}

	struct warden_event *e = warden_reserve_event(WARDEN_BPFLOAD);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_BPFLOAD;
	fill_actor(e);
	/* W2K-29's residual, closed at the only point it can be: the loader's
	 * executable identity is taken here, while the task is guaranteed alive, so
	 * a loader that exits before userspace enriches the record is still named by
	 * a file rather than by a name it picked for itself. */
	fill_exe_inode(e, false);
	e->aux = cmd;
	e->aux2 = (cmd == BPF_PROG_LOAD) ? BPF_CORE_READ(attr, prog_type) : 0;

	count_submit(WARDEN_BPFLOAD);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ── 12. mount: the container-escape / host-fs-exposure tripwire (T10) ─────── */
/*
 * A mount is how a contained attacker breaks containment: bind-mounting the host
 * root or /proc into the container, mounting the host's block device, or
 * over-mounting a sensitive path. Every mount(2) — whatever the flags or fs type
 * — passes through security_sb_mount. On a running production host mounts are
 * rare and almost always administrative, so surfacing each one (with the source
 * and flags) and letting userspace judge which are suspicious (a bind mount of a
 * host path, a mount landing inside an app/container cgroup) is cheap and high
 * signal.
 *
 * security_sb_mount(const char *dev_name, const struct path *path,
 *                   const char *type, unsigned long flags, void *data)
 * By this hook the syscall has copied dev_name/type into KERNEL memory, so we
 * read them with the kernel accessor. dev_name is the mount SOURCE — for a bind
 * mount, the host path being grafted in. That source is the tell userspace judges:
 * a bind of a watched host path (/dev, /etc, the container-runtime sockets) is the
 * escape shape, while a sandbox's own sub-mounts (under /oldroot, /proc/self/fd,
 * a systemd namespace staging dir) are rejected by prefix. We do NOT capture the
 * destination: a hardened systemd unit binds real host /dev nodes to the SAME
 * target path (/dev/null → /dev/null inside its private namespace), so the target
 * is not a reliable sandbox-vs-escape discriminator; the source allowlist is.
 */
static __always_inline void fill_mount_target(struct warden_event *e,
					      struct dentry *dentry)
{
	if (!dentry)
		return;

	struct dentry *d1 = BPF_CORE_READ(dentry, d_parent);
	struct dentry *d2 = BPF_CORE_READ(d1, d_parent);
	struct dentry *d3 = BPF_CORE_READ(d2, d_parent);

	const unsigned char *n0 = BPF_CORE_READ(dentry, d_name.name);
	const unsigned char *n1 = BPF_CORE_READ(d1, d_name.name);
	if (n0)
		bpf_probe_read_kernel_str(e->daddr, sizeof(e->daddr), n0);
	if (n1) {
		__u8 p1[16] = {};
		bpf_probe_read_kernel_str(p1, sizeof(p1), n1);
		__builtin_memcpy(&e->cap_old, p1, 8);
		__builtin_memcpy(&e->cap_new, p1 + 8, 8);
	}
	if (d2 && d2 == d3)
		e->aux2 |= WARDEN_MOUNT_TARGET_ROOT;
}

static __always_inline __u32 classify_mount_fstype(const char *type)
{
	if (!type)
		return WARDEN_MOUNT_FS_NONE;
	char fs[12] = {};
	bpf_probe_read_kernel_str(fs, sizeof(fs), type);
	if (fs[0] == 'c' && fs[1] == 'g' && fs[2] == 'r' && fs[3] == 'o' &&
	    fs[4] == 'u' && fs[5] == 'p') {
		if (fs[6] == '\0')
			return WARDEN_MOUNT_FS_CGROUP;
		if (fs[6] == '2' && fs[7] == '\0')
			return WARDEN_MOUNT_FS_CGROUP2;
	}
	if (fs[0] == 'd' && fs[1] == 'e' && fs[2] == 'b' && fs[3] == 'u' &&
	    fs[4] == 'g' && fs[5] == 'f' && fs[6] == 's' && fs[7] == '\0')
		return WARDEN_MOUNT_FS_DEBUGFS;
	if (fs[0] == 't' && fs[1] == 'r' && fs[2] == 'a' && fs[3] == 'c' &&
	    fs[4] == 'e' && fs[5] == 'f' && fs[6] == 's' && fs[7] == '\0')
		return WARDEN_MOUNT_FS_TRACEFS;
	if (fs[0] == 's' && fs[1] == 'e' && fs[2] == 'c' && fs[3] == 'u' &&
	    fs[4] == 'r' && fs[5] == 'i' && fs[6] == 't' && fs[7] == 'y' &&
	    fs[8] == 'f' && fs[9] == 's' && fs[10] == '\0')
		return WARDEN_MOUNT_FS_SECURITYFS;
	if (fs[0] == 'd' && fs[1] == 'e' && fs[2] == 'v' && fs[3] == 't' &&
	    fs[4] == 'm' && fs[5] == 'p' && fs[6] == 'f' && fs[7] == 's' &&
	    fs[8] == '\0')
		return WARDEN_MOUNT_FS_DEVTMPFS;
	if (fs[0] == 'p' && fs[1] == 'r' && fs[2] == 'o' && fs[3] == 'c' &&
	    fs[4] == '\0')
		return WARDEN_MOUNT_FS_PROC;
	if (fs[0] == 's' && fs[1] == 'y' && fs[2] == 's' && fs[3] == 'f' &&
	    fs[4] == 's' && fs[5] == '\0')
		return WARDEN_MOUNT_FS_SYSFS;
	return WARDEN_MOUNT_FS_NONE;
}

SEC("kprobe/security_sb_mount")
int BPF_KPROBE(warden_on_sb_mount, const char *dev_name, const struct path *path,
	       const char *type, unsigned long flags)
{
	if (!sensor_emitting(CFG_MOUNT_EMIT))
		return 0;

	struct warden_event *e = warden_reserve_event(WARDEN_MOUNT);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_MOUNT;
	fill_actor(e);
	fill_exe_inode(e, false);
	/* R24-T1-03: Mask out top 4 synthetic discriminator bits (MOVE_MOUNT/PIVOT_ROOT/UMOUNT/TRUNCATED). */
	e->aux = (__u32)flags & 0x0FFFFFFFu;
	e->aux2 = classify_mount_fstype(type);

	/* dev_name can be NULL (e.g. a remount or a virtual fs); leave filename empty
	 * in that case. It's a kernel string here, copied in by the mount syscall. */
	if (dev_name)
		bpf_probe_read_kernel_str(&e->filename, sizeof(e->filename), dev_name);
	if (path) {
		struct dentry *dentry = BPF_CORE_READ(path, dentry);
		fill_mount_target(e, dentry);
	}

	count_submit(WARDEN_MOUNT);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("kprobe/security_move_mount")
int BPF_KPROBE(warden_on_move_mount, const struct path *from_path,
	       const struct path *to_path)
{
	if (!sensor_emitting(CFG_MOUNT_EMIT))
		return 0;

	struct warden_event *e = warden_reserve_event(WARDEN_MOUNT);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_MOUNT;
	fill_actor(e);
	fill_exe_inode(e, false);
	/* W8-H02: Tag move_mount(2) with WARDEN_MOUNT_MOVE_MOUNT and capture the
	 * 4-component dentry ladder rather than only the leaf dentry name. */
	e->aux = WARDEN_MOUNT_MOVE_MOUNT;

	if (from_path) {
		/* R45-T1-01: Classify source filesystem type on new mount API
		 * (fsopen/fsmount/move_mount) so kernel-FS and container-escape
		 * detection in userspace receives the real fstype in aux2. */
		struct vfsmount *mnt = BPF_CORE_READ(from_path, mnt);
		if (mnt) {
			struct super_block *sb = BPF_CORE_READ(mnt, mnt_sb);
			const char *fstype = sb ? BPF_CORE_READ(sb, s_type, name) : NULL;
			e->aux2 = classify_mount_fstype(fstype);
		}
		struct dentry *dentry = BPF_CORE_READ(from_path, dentry);
		if (dentry) {
			fill_dentry_ladder(e, dentry);
			/* R25-T2-08: Check if the 4-level ladder reached root; if d3 != d3->d_parent,
			 * the path is truncated and userspace must NOT fabricate a leading '/'. */
			struct dentry *d1 = BPF_CORE_READ(dentry, d_parent);
			struct dentry *d2 = BPF_CORE_READ(d1, d_parent);
			struct dentry *d3 = BPF_CORE_READ(d2, d_parent);
			struct dentry *d4 = BPF_CORE_READ(d3, d_parent);
			if (d3 && d4 && d3 != d4)
				e->aux |= WARDEN_MOUNT_MOVE_SRC_TRUNCATED;
		}
	}
	if (to_path) {
		struct dentry *dentry = BPF_CORE_READ(to_path, dentry);
		fill_mount_target(e, dentry);
	}

	count_submit(WARDEN_MOUNT);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* RC7-254: pivot_root(2) & umount2(2) hooks for mount-namespace / tracefs tamper. */
SEC("kprobe/security_sb_pivotroot")
int BPF_KPROBE(warden_on_sb_pivotroot, const struct path *old_path,
	       const struct path *new_path)
{
	if (!sensor_emitting(CFG_MOUNT_EMIT))
		return 0;

	struct warden_event *e = warden_reserve_event(WARDEN_MOUNT);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_MOUNT;
	fill_actor(e);
	fill_exe_inode(e, false);
	e->aux = WARDEN_MOUNT_PIVOT_ROOT;
	if (new_path) {
		struct dentry *dentry = BPF_CORE_READ(new_path, dentry);
		if (dentry)
			fill_dentry_ladder(e, dentry);
	}
	if (old_path) {
		struct dentry *dentry = BPF_CORE_READ(old_path, dentry);
		fill_mount_target(e, dentry);
	}
	count_submit(WARDEN_MOUNT);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("kprobe/security_sb_umount")
int BPF_KPROBE(warden_on_sb_umount, struct vfsmount *mnt, int flags)
{
	if (!sensor_emitting(CFG_MOUNT_EMIT))
		return 0;

	struct warden_event *e = warden_reserve_event(WARDEN_MOUNT);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_MOUNT;
	fill_actor(e);
	fill_exe_inode(e, false);
	e->aux = ((__u32)flags & 0xFFFFu) | WARDEN_MOUNT_UMOUNT;
	if (mnt) {
		struct super_block *sb = BPF_CORE_READ(mnt, mnt_sb);
		const char *fstype = sb ? BPF_CORE_READ(sb, s_type, name) : NULL;
		e->aux2 = classify_mount_fstype(fstype);
		struct dentry *dentry = BPF_CORE_READ(mnt, mnt_root);
		if (dentry) {
			fill_dentry_ladder(e, dentry);
			fill_mount_target(e, dentry);
		}
	}
	count_submit(WARDEN_MOUNT);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ══ ENFORCING LAYER: BPF-LSM guards that can return -EPERM ══════════════════
 *
 * Everything above this line OBSERVES: a kprobe/tracepoint fires during or after
 * an operation and can only report it. The programs below are different in kind.
 * They are SEC("lsm/<hook>") — they attach to the kernel's LSM MAC layer, run as
 * part of the access-control decision itself, and their RETURN VALUE is honoured:
 * a nonzero (negative errno) return DENIES the operation before it happens. This
 * is the difference between "the wallet key was read, and we logged it" and "the
 * read was refused." It is real prevention, and it works even against root,
 * because the LSM hook runs regardless of uid.
 *
 * With that power comes the failure mode: a wrong deny can lock the machine out
 * of its own files. So the whole layer is SHADOW-FIRST. Each guard does the full
 * lookup and decision, emits a WARDEN_ACCESS record either way, but only actually
 * returns -EPERM when enforce_armed() (CFG_ENFORCE_ARM == 1). Unarmed — the
 * default — it logs a "would-deny" and returns 0 (allow). An operator watches the
 * shadow findings until they trust them, THEN arms denial with a single flip.
 *
 * REQUIREMENT: these attach only when the kernel's active LSM list includes "bpf"
 * (needs CONFIG_BPF_LSM=y AND `lsm=...,bpf` on the kernel command line). Where bpf
 * is not an active LSM the loader logs a loud warning and Warden runs as before —
 * all 12 observational sensors, no enforcement. The guards never trip Warden's own
 * accesses: the agent runs as the authorized uid for the files it manages, and in
 * any case reads config before these attach.
 */

/* Decide and record one guarded-inode access. Shared by all six LSM programs.
 * Returns the value the LSM hook should propagate: 0 (allow) always in shadow, or
 * -EPERM when armed AND the actor is unauthorised for a denied intent. `inode` is
 * the file's inode; `intent` is the WARDEN_INTENT_* bits this operation carries.
 *
 * The decision is deliberately tiny and branch-cheap — it runs on the open/mmap/
 * unlink/rename/setattr hot path for EVERY file, so the common case (inode not
 * guarded) is a single hash lookup that misses and returns 0 immediately. */
static __attribute__((noinline)) int guard_inode_decide(struct warden_guard_policy *pol,
						      __u64 dev, __u64 ino,
						      __u32 intent, __u32 hook)
{
	/* WARDEN-V6-03 / RC7-255: Ancestor directory inodes pinned with DIR_NO_RENAME
	 * block unauthorized rename/unlink/setattr (chmod/chown/truncate) tampers, never
	 * normal directory traversal/reads. */
	if ((pol->flags & WARDEN_GUARD_DIR_NO_RENAME) != 0 &&
	    hook != WARDEN_ACCESS_RENAME && hook != WARDEN_ACCESS_UNLINK &&
	    hook != WARDEN_ACCESS_SETATTR && hook != WARDEN_ACCESS_MOUNT)
		return 0;

	/* Does this operation's intent intersect either what we deny OR what we
	 * observe metadata-only (`observe_intents` for [[sensitive_files]])? */
	bool deny_hit = (intent & pol->deny_intents) != 0;
	bool observe_hit = (intent & pol->observe_intents) != 0;
	if (!deny_hit && !observe_hit)
		return 0;

	/* Warden must be able to resolve the guarded paths it owns (periodic and
	 * event-driven inode refresh, access-target resolution) without its own
	 * metadata stat being denied or emitted as another ACCESS event. Only
	 * getattr is exempt for the agent itself: content reads and writes still
	 * traverse the open/read guards. Without this, armed guarded_files deny
	 * Warden's own stat (self-lockout), and every emitted ACCESS event causes
	 * resolve_access_target() to stat the guarded path again, feeding an
	 * unbounded event/stat loop. */
	if (hook == WARDEN_ACCESS_GETATTR) {
		__u32 guard_self_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
		__u32 guard_agent_tgid = agent_self_tgid();
		if (guard_agent_tgid != 0 && guard_self_tgid == guard_agent_tgid)
			return 0;
	}

	/* Attribution checks both real uid and fsuid (so a setuid-root binary run
	 * by `authorized_uid` cannot bypass `deny_intents` when ALLOW_ROOT is off).
	 * Sensitive-file observation (`observe_hit` when `!deny_hit` or authorized)
	 * emits metadata-only WARDEN_ACCESS with WARDEN_ACCESS_OBSERVED and NEVER
	 * returns -EPERM. */
	/* R43-T1-03: Check real uid, effective euid, AND fsuid so a setuid-root
	 * binary that calls setfsuid(authorized_uid) cannot bypass deny_intents
	 * when WARDEN_GUARD_ALLOW_ROOT is disabled. */
	__u32 uid = (__u32)bpf_get_current_uid_gid();
	struct task_struct *task = bpf_get_current_task_btf();
	__u32 euid = BPF_CORE_READ(task, cred, euid.val);
	__u32 fsuid = BPF_CORE_READ(task, cred, fsuid.val);
	bool allow_root = (pol->flags & WARDEN_GUARD_ALLOW_ROOT) != 0;
	bool authorized_for_deny =
		(uid == pol->authorized_uid && euid == pol->authorized_uid &&
		 fsuid == pol->authorized_uid) ||
		(allow_root && uid == 0 && euid == 0 && fsuid == 0);
	if (!authorized_for_deny && (pol->flags & WARDEN_GUARD_ALLOW_INIT)) {
		__u32 self_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
		__u32 agent_tgid = agent_self_tgid();
		if (self_tgid == 1 || (agent_tgid != 0 && self_tgid == agent_tgid))
			authorized_for_deny = true;
	}

	/* Stage 3 / RASA-031 / RC7-091: binary-inode pinning with taint checks.
	 * Deny if task was tainted (unsafe exec/LD_PRELOAD/PR_SET_MM_EXE_FILE/
	 * untrusted mmap), or if task->mm->exe_file fails both inode-storage and
	 * `(s_dev, i_ino)` matching against `authorized_exe_*`. */
	if (authorized_for_deny && (pol->flags & WARDEN_GUARD_REQUIRE_EXE)) {
		__u32 self_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
		__u32 taint = get_current_task_taint(self_tgid);
		if (taint != 0) {
			authorized_for_deny = false;
		} else {
			struct mm_struct *mm = task ? task->mm : NULL;
			struct file *exe = mm ? mm->exe_file : NULL;
			struct inode *exe_inode = exe ? exe->f_inode : NULL;
			if (!exe_inode) {
				authorized_for_deny = false;
			} else {
				struct warden_inode_key *auth_tag =
					bpf_inode_storage_get(&authorized_exe_storage, exe_inode, 0, 0);
				bool tag_ok = auth_tag &&
					      auth_tag->dev == pol->authorized_exe_dev &&
					      auth_tag->ino == pol->authorized_exe_ino;
				if (!tag_ok) {
					__u64 exe_dev = (__u64)BPF_CORE_READ(exe_inode, i_sb, s_dev);
					__u64 exe_ino = (__u64)BPF_CORE_READ(exe_inode, i_ino);
					if (exe_dev != pol->authorized_exe_dev ||
					    exe_ino != pol->authorized_exe_ino) {
						authorized_for_deny = false;
					}
				}
			}
		}
	}

	bool unauthorized_deny = deny_hit && !authorized_for_deny;
	if (!unauthorized_deny && !observe_hit)
		return 0;

	/* Unauthorised touch of a guarded inode with a denied intent. Decide the
	 * verdict FIRST (armed ⇒ deny), so we can stamp it into the record we emit.
	 * The verdict is kept in a volatile slot: with the shipped clang, the folded
	 * `armed ? -EPERM : 0` form is rejected by the BPF verifier, so the two
	 * constants are materialised on separate paths and re-checked on return. */
	bool armed = unauthorized_deny && enforce_armed();
	volatile int verdict = 0;
	if (armed)
		verdict = -EPERM;

	/* Emit a WARDEN_ACCESS record if the access sensor is emitting. We still
	 * enforce the verdict even if emission is muted — denial must not depend on a
	 * log channel — but muting lets an operator quiet a noisy shadow window. */
	if (sensor_emitting(CFG_ACCESS_EMIT)) {
		struct warden_event *e = warden_reserve_event(WARDEN_ACCESS);
		if (e) {
			__builtin_memset(e, 0, sizeof(*e));
			e->kind = WARDEN_ACCESS;
			fill_actor(e);
			fill_exe_inode(e, false);
			e->aux = hook; /* enum warden_access_hook — which chokepoint fired */
			e->aux2 = (intent & 0xF)
				| (armed ? WARDEN_ACCESS_DENIED : 0)
				| (observe_hit ? WARDEN_ACCESS_OBSERVED : 0)
				| (allow_root ? WARDEN_ACCESS_ALLOW_ROOT : 0)
				| (unauthorized_deny ? WARDEN_ACCESS_WOULD_DENY : 0);
			e->cap_old = dev;
			e->cap_new = ino;
			e->target_pid = pol->authorized_uid; /* who WAS authorised (reused slot) */
			count_submit(WARDEN_ACCESS);
			bpf_ringbuf_submit(e, 0);
		}
		/* If ring is full, warden_reserve_event() already counted the drop
		 * via count_drop(WARDEN_ACCESS), and we still return the verdict
		 * below so denial never depends on the log channel. */
	}

	if (verdict < 0)
		return -EPERM;
	return 0;
}

static __always_inline int guard_inode(struct inode *inode, __u32 intent, __u32 hook)
{
	if (!inode)
		return 0;

	/* RC7-091: Check direct kernel `BPF_MAP_TYPE_INODE_STORAGE` first so Btrfs
	 * subvolume `anon_dev` and OverlayFS backing vs overlay `s_dev` differences
	 * never miss; fall back to `(s_dev, i_ino)` hash map for pre-5.10 / compatibility. */
	struct warden_guard_policy *pol =
		bpf_inode_storage_get(&guarded_inode_storage, inode, 0, 0);
	struct warden_inode_key key = {};
	key.ino = BPF_CORE_READ(inode, i_ino);
	key.dev = BPF_CORE_READ(inode, i_sb, s_dev);
	if (key.ino == 0)
		return 0; /* anon/pipe/socket inode — never a guarded file */

	if (pol) {
		/* R30-T1-03: Keep guard_kdev_map synced with kernel (i_sb->s_dev, i_ino). */
		struct warden_guard_policy *mirror = bpf_map_lookup_elem(&guard_kdev_map, &key);
		if (!mirror || mirror->deny_intents != pol->deny_intents ||
		    mirror->authorized_uid != pol->authorized_uid ||
		    mirror->flags != pol->flags ||
		    mirror->observe_intents != pol->observe_intents ||
		    mirror->authorized_exe_dev != pol->authorized_exe_dev ||
		    mirror->authorized_exe_ino != pol->authorized_exe_ino)
			if (bpf_map_update_elem(&guard_kdev_map, &key, pol, BPF_ANY) < 0) {
				__u32 z = 0;
				__u32 one = 1;
				bpf_map_update_elem(&guard_kdev_overflow, &z, &one, BPF_ANY);
			}
	} else {
		if (bpf_map_lookup_elem(&guard_kdev_map, &key))
			bpf_map_delete_elem(&guard_kdev_map, &key);
		pol = bpf_map_lookup_elem(&guarded_inodes, &key);
		if (!pol)
			return 0; /* not a file we guard — the overwhelmingly common path */
	}
	return guard_inode_decide(pol, (__u64)key.dev, (__u64)key.ino, intent, hook);
}

/* MH-05: resolve an `arg`-supplied fd to its `(s_dev, i_ino)` identity using
 * bounded scalar probe reads. The fd table can reside in a dynamically resized
 * array, so this walks current->files->fdt->fd[fd] instead of assuming the
 * embedded `fdtab` inline array. All guarded inodes are present in the
 * `guarded_inodes` hash map, so the returned key can be adjudicated by the same
 * guard_inode_decide() path without fabricating an untrusted struct pointer. */
static __always_inline bool current_fd_inode_key(int fd, __u64 *dev_out, __u64 *ino_out)
{
	if (fd < 0 || !dev_out || !ino_out)
		return false;
	struct task_struct *task = bpf_get_current_task_btf();
	if (!task)
		return false;
	struct files_struct *files = BPF_CORE_READ(task, files);
	if (!files)
		return false;
	struct fdtable *fdt = BPF_CORE_READ(files, fdt);
	if (!fdt)
		return false;
	__u32 ufd = (__u32)fd;
	__u32 max_fds = BPF_CORE_READ(fdt, max_fds);
	if (ufd >= max_fds)
		return false;
	struct file **fds = BPF_CORE_READ(fdt, fd);
	if (!fds)
		return false;
	struct file *file = NULL;
	if (bpf_probe_read_kernel(&file, sizeof(file), &fds[ufd]) < 0 || !file)
		return false;
	struct inode *inode = BPF_CORE_READ(file, f_inode);
	if (!inode)
		return false;
	__u64 ino = (__u64)BPF_CORE_READ(inode, i_ino);
	if (ino == 0)
		return false;
	__u64 dev = (__u64)BPF_CORE_READ(inode, i_sb, s_dev);
	*dev_out = dev;
	*ino_out = ino;
	return true;
}

static __attribute__((noinline)) int guard_fd_inode(int fd, __u32 intent, __u32 hook,
						   __u32 seq)
{
	__u32 seqv = seq;
	asm volatile("" : "+r"(seqv));
	__u64 dev = 0;
	__u64 ino = 0;
	if (!current_fd_inode_key(fd, &dev, &ino))
		return enforce_armed() ? -EPERM : 0;
	struct warden_inode_key key = {};
	key.dev = dev;
	key.ino = ino;
	struct warden_guard_policy *pol = bpf_map_lookup_elem(&guarded_inodes, &key);
	if (!pol)
		pol = bpf_map_lookup_elem(&guard_kdev_map, &key);
	if (!pol) {
		/* R43-T1-02: If non-evicting guard_kdev_map ever hit capacity, fail
		 * closed on reflink/dedupe fd checks while armed. */
		__u32 z = 0;
		__u32 *ovf = bpf_map_lookup_elem(&guard_kdev_overflow, &z);
		if (ovf && *ovf != 0 && enforce_armed())
			return -EPERM;
		return 0;
	}
	int ret = guard_inode_decide(pol, dev, ino, intent, hook);
	/* Keep the caller's per-iteration sequence value live to the end of the
	 * call: on kernels with the 6.8 verifier (inexact loop-state comparison
	 * inside a callee frame), an unused argument lets the verifier collapse
	 * successive loop iterations into a false "infinite loop" at an interior
	 * instruction. The guard never passes this sentinel. */
	if (seqv == 0xFFFFFFFFU)
		return 0;
	return ret;
}

struct warden_dedupe_range_hdr {
	__u64 src_offset;
	__u64 src_length;
	__u16 dest_count;
	__u16 reserved1;
	__u32 reserved2;
};

/* ── 13. lsm/file_open: deny an unauthorised OPEN of a guarded file (T2/T9) ─── */
/*
 * int file_open(struct file *file)
 * The MAC gate every open(2)/openat(2) passes through, AFTER the path has been
 * resolved to a struct file (so no symlink/`..` games) but BEFORE the fd is
 * usable. f_mode tells us read vs write intent. Returning -EPERM here is a clean
 * EACCES/EPERM to the caller — the file is never handed over. This is the primary
 * secret-file guard: it turns "root read your wallet key" into "permission denied".
 */
SEC("lsm/file_open")
int BPF_PROG(warden_guard_file_open, struct file *file)
{
	if (!file)
		return 0;
	struct inode *inode = file->f_inode;
	fmode_t mode = BPF_CORE_READ(file, f_mode);

	__u32 intent = 0;
	if (mode & FMODE_READ)
		intent |= WARDEN_INTENT_READ;
	if (mode & FMODE_WRITE)
		intent |= WARDEN_INTENT_WRITE;
	if (mode & FMODE_EXEC)
		intent |= WARDEN_INTENT_EXEC;
	if (intent == 0)
		intent = WARDEN_INTENT_READ; /* an open with no mode bits still reads metadata */

	int ret = guard_inode(inode, intent, WARDEN_ACCESS_OPEN);
	return ret;
}

/* Optional metadata/stat guard covering O_PATH + fstat/statx inspection on
 * guarded non-directory inodes (directories bypass so path traversal/ls stay fast). */
SEC("lsm/inode_getattr")
int BPF_PROG(warden_guard_inode_getattr, const struct path *path)
{
	if (!path)
		return 0;
	struct dentry *dentry = path->dentry;
	if (!dentry)
		return 0;
	struct inode *inode = dentry->d_inode;
	if (!inode)
		return 0;
	umode_t mode = BPF_CORE_READ(inode, i_mode);
	if ((mode & 0170000) == 0040000) /* S_ISDIR */
		return 0;
	return guard_inode(inode, WARDEN_INTENT_READ, WARDEN_ACCESS_GETATTR);
}

/* ── 14. lsm/mmap_file: deny an unauthorised memory-map of a guarded file ───── */
/*
 * int mmap_file(struct file *file, unsigned long reqprot, unsigned long prot,
 *               unsigned long flags)
 * mmap is the second read path: a file can be mapped PROT_READ and its bytes
 * pulled out without ever calling read(2). file is NULL for an anonymous mapping
 * (guard_inode handles NULL). prot carries the intended access.
 *
 * WRITE intent only applies to a SHARED mapping: MAP_SHARED|PROT_WRITE writes
 * land in the page cache and therefore in the file, which is the tamper this
 * guard exists to stop. MAP_PRIVATE|PROT_WRITE is copy-on-write and changes
 * nothing on disk — and it is what the loader requests for every binary's data
 * segment. Denying private writable maps made a guarded executable die with
 * SIGSEGV on exec (the live failure this fix comes from), which would have
 * turned "protect the guardian" into "the guardian can never restart".
 */
SEC("lsm/mmap_file")
int BPF_PROG(warden_guard_mmap_file, struct file *file, unsigned long reqprot,
	     unsigned long prot, unsigned long flags)
{
	unsigned long eff_prot = expand_read_implies_exec(reqprot | prot);

	if (!file)
		return 0;

	struct inode *inode = file->f_inode;

	/* RASA-031: Taint on ephemeral/unlinked OR non-root/group-or-world-writable
	 * PROT_EXEC file mappings (untrusted dynamic library injection defense). */
	if (eff_prot & PROT_EXEC)
		taint_untrusted_file_exec_mmap(file);

	__u32 intent = 0;
	if (eff_prot & PROT_READ)
		intent |= WARDEN_INTENT_READ;
	if ((eff_prot & PROT_WRITE) && (flags & MAP_SHARED))
		intent |= WARDEN_INTENT_WRITE;
	if (eff_prot & PROT_EXEC)
		intent |= WARDEN_INTENT_EXEC;
	if (intent == 0)
		intent = WARDEN_INTENT_READ;

	return guard_inode(inode, intent, WARDEN_ACCESS_MMAP);
}

/* ── 14b. lsm/file_mprotect: deny mprotect() privilege escalation on guarded mmap ─ */
SEC("lsm/file_mprotect")
int BPF_PROG(warden_guard_file_mprotect, struct vm_area_struct *vma,
	     unsigned long reqprot, unsigned long prot)
{
	unsigned long eff_prot = expand_read_implies_exec(reqprot | prot);
	if (!vma)
		return 0;
	struct file *file = vma->vm_file;
	if (!file)
		return 0;

	struct inode *inode = file->f_inode;
	if (eff_prot & PROT_EXEC)
		taint_untrusted_file_exec_mmap(file);
	unsigned long vm_flags = BPF_CORE_READ(vma, vm_flags);

	__u32 intent = 0;
	if (eff_prot & PROT_READ)
		intent |= WARDEN_INTENT_READ;
	if ((eff_prot & PROT_WRITE) && (vm_flags & VM_SHARED))
		intent |= WARDEN_INTENT_WRITE;
	if (eff_prot & PROT_EXEC)
		intent |= WARDEN_INTENT_EXEC;
	if (intent == 0)
		intent = WARDEN_INTENT_READ;

	return guard_inode(inode, intent, WARDEN_ACCESS_MPROTECT);
}

/* ── 15. lsm/inode_unlink: deny an unauthorised DELETE of a guarded file ────── */
/*
 * int inode_unlink(struct inode *dir, struct dentry *dentry)
 * dentry->d_inode is the inode being unlinked. Deleting a guarded file is a WRITE-
 * class tamper (removing the audit log, the key, the allowlist). We guard the
 * target inode, not the directory.
 */
SEC("lsm/inode_unlink")
int BPF_PROG(warden_guard_inode_unlink, struct inode *dir, struct dentry *dentry)
{
	if (!dentry)
		return 0;
	struct inode *inode = dentry->d_inode;
	return guard_inode(inode, WARDEN_INTENT_WRITE, WARDEN_ACCESS_UNLINK);
}

/* W8-L01: lsm/inode_rmdir: deny an unauthorised RMDIR of a guarded ancestor directory */
SEC("lsm/inode_rmdir")
int BPF_PROG(warden_guard_inode_rmdir, struct inode *dir, struct dentry *dentry)
{
	if (!dentry)
		return 0;
	struct inode *inode = dentry->d_inode;
	return guard_inode(inode, WARDEN_INTENT_WRITE, WARDEN_ACCESS_UNLINK);
}

/* RASA-034: lsm/inode_link: deny hardlink pinning of a guarded inode across rotation */
SEC("lsm/inode_link")
int BPF_PROG(warden_guard_inode_link, struct dentry *old_dentry, struct inode *dir,
	     struct dentry *new_dentry)
{
	if (!old_dentry)
		return 0;
	struct inode *inode = old_dentry->d_inode;
	return guard_inode(inode, WARDEN_INTENT_WRITE, WARDEN_ACCESS_RENAME);
}

/* ── 16. lsm/inode_rename: deny an unauthorised RENAME over/of a guarded file ─ */
/*
 * int inode_rename(struct inode *old_dir, struct dentry *old_dentry,
 *                  struct inode *new_dir, struct dentry *new_dentry)
 * Two inodes matter: renaming the guarded file AWAY (old_dentry's inode) and
 * renaming something OVER the guarded file (new_dentry's inode, if it exists —
 * the classic "swap a trojan in over the real binary/key" move). We guard both;
 * either being a denied guarded inode is refused. Ransomware's rename-to-.locked
 * over the victim is exactly the second shape.
 */
SEC("lsm/inode_rename")
int BPF_PROG(warden_guard_inode_rename, struct inode *old_dir, struct dentry *old_dentry,
	     struct inode *new_dir, struct dentry *new_dentry)
{
	if (!old_dentry)
		return 0;
	struct inode *old_inode = old_dentry->d_inode;
	int ret = guard_inode(old_inode, WARDEN_INTENT_WRITE, WARDEN_ACCESS_RENAME);
	if (ret)
		return ret;
	if (!new_dentry)
		return 0;
	struct inode *new_inode = new_dentry->d_inode;
	return guard_inode(new_inode, WARDEN_INTENT_WRITE, WARDEN_ACCESS_RENAME);
}

/* ── 17. lsm/inode_setattr: deny unauthorised chmod/chown/truncate of a guard ─ */
/*
 * int inode_setattr(struct mnt_idmap *idmap, struct dentry *dentry, struct iattr *attr)
 * chmod, chown, and truncate all flow through setattr. An attacker who can't read
 * a key might still try to chmod it world-readable, chown it to themselves, or
 * truncate an append-only log to zero — all WRITE-class tampers on the inode.
 */
/* Linux >= 6.9: security_inode_setattr(struct mnt_idmap *idmap, struct dentry *dentry, struct iattr *attr) */
SEC("lsm/inode_setattr")
int BPF_PROG(warden_guard_inode_setattr, struct mnt_idmap *idmap, struct dentry *dentry,
	     struct iattr *attr)
{
	if (!dentry)
		return 0;
	struct inode *inode = dentry->d_inode;
	return guard_inode(inode, WARDEN_INTENT_WRITE, WARDEN_ACCESS_SETATTR);
}

/* Linux < 6.9 (5.14, 5.15, 6.1, 6.8): security_inode_setattr(struct dentry *dentry, struct iattr *attr)
 * Selected automatically by userspace via host BTF `bpf_lsm_inode_setattr` vlen/arg inspection. */
SEC("lsm/inode_setattr")
int BPF_PROG(warden_guard_inode_setattr_legacy, struct dentry *dentry, struct iattr *attr)
{
	if (!dentry)
		return 0;
	struct inode *inode = dentry->d_inode;
	return guard_inode(inode, WARDEN_INTENT_WRITE, WARDEN_ACCESS_SETATTR);
}

/* ── 18. lsm/file_permission: revoke I/O through a pre-existing fd (W-R2) ───── */
/*
 * int file_permission(struct file *file, int mask)
 *
 * The five hooks above gate ACQUISITION: open(2), mmap(2), unlink, rename and
 * setattr. They cannot see a descriptor that was already open when the guard was
 * armed — the open happened before there was a policy to check, and every later
 * write(2)/read(2) on that fd is a fresh operation on an already-granted file.
 * That was the W-R2 gap: a process that opened a guarded key before arming kept
 * reading and writing it while the guard reported the file as protected.
 *
 * file_permission is the kernel's per-I/O MAC chokepoint: vfs_read/vfs_write call
 * security_file_permission() on every operation, whatever the fd's age, and the
 * hook's return value is honoured. Checking (dev, ino) here therefore retracts
 * access through a descriptor opened before the policy existed. It is also the
 * only hook that sees a write through an fd the actor opened while it was still
 * authorised (e.g. it changed uid afterwards).
 *
 * `mask` is MAY_READ / MAY_WRITE / MAY_APPEND / MAY_EXEC. MAY_APPEND is a write;
 * O_APPEND writes must not slip past a WRITE denial. A zero mask means the kernel
 * asked nothing actionable, so return before the (cheap, but hot) map lookup.
 *
 * Residual gap, stated rather than papered over: a memory mapping CREATED BEFORE
 * arming is not revoked by this hook. Per-store page faults do not pass through
 * file_permission, and there is no per-write LSM hook for an established
 * writable mapping; denying one would require revoking the mapping itself
 * (mmap_file only fires at mmap time, and file_mprotect only at mprotect). An
 * attacker who mapped the key writable before arming can still write through
 * that mapping. This is the remaining half of W-R2 and is documented in README.
 *
 * This runs on every read/write of every file, so the common case must stay a
 * single hash miss. guard_inode does exactly one lookup for an unguarded inode.
 */
/* ── RASA-031 / RASA-052 / RC7-253 / W8-HI-01..09 LSM enforcement & attribution ── */

SEC("lsm/bprm_check_security")
int BPF_PROG(warden_guard_bprm_check, struct linux_binprm *bprm)
{
	__u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	if (tgid == 0)
		return 0;
	unsigned int unsafe_flags = BPF_CORE_READ(bprm, unsafe);
	struct file *bprm_file = BPF_CORE_READ(bprm, file);
	if ((unsafe_flags & (LSM_UNSAFE_NO_NEW_PRIVS | LSM_UNSAFE_PTRACE | LSM_UNSAFE_PTRACE_CAP)) ||
	    (bprm_file && classify_file_backing(bprm_file) != 0)) {
		set_task_taint(tgid, WARDEN_TASK_TAINT_UNSAFE_EXEC);
	}
	return 0;
}

/* MH-06: execve() used to clear the task taint on every clean binary. A
 * process could therefore cleanse UNTRUSTED_EXEC_MMAP / PTRACE_ATTACH taint by
 * exec'ing a benign binary with LD_PRELOAD=/LD_AUDIT= pointing at a library it
 * planted, and the loader would inject code into the fresh process image. Scan
 * the copied envp/argv region below bprm->exec (immutable at this hook; the
 * kernel has already switched to the new mm) for the loader's environment
 * assignments. The scan is bounded to 8 KiB; anything larger or unreadable is
 * conservatively treated as hijacked rather than cleared. */
#define WARDEN_ENV_SCAN_MAX    8192U
#define WARDEN_ENV_CHUNK       128U
#define WARDEN_ENV_LOOKAHEAD   8U
#define WARDEN_ENV_READ        (WARDEN_ENV_CHUNK + WARDEN_ENV_LOOKAHEAD)
#define WARDEN_ENV_SCAN_CHUNKS ((WARDEN_ENV_SCAN_MAX + WARDEN_ENV_CHUNK - 1) / WARDEN_ENV_CHUNK)
#define WARDEN_ENV_WORDS       (WARDEN_ENV_READ / 8U)
#define WARDEN_ENV_CHUNK_WORDS (WARDEN_ENV_CHUNK / 8U)
#define WARDEN_ENV_BYTES       0x0101010101010101ULL
#define WARDEN_ENV_LOW7        0x7f7f7f7f7f7f7f7fULL
#define WARDEN_ENV_HIGH        0x8080808080808080ULL

/* SWAR byte-equality: bit 8j+7 is set iff byte j of @word equals @ch. Every
 * comparison is arithmetic/bitwise, so the scan has no per-byte conditional
 * branch and stays inside the verifier's complexity budget. */
static __always_inline __u64 env_eq_mask(__u64 word, __u8 ch)
{
	__u64 x = word ^ ((__u64)ch * WARDEN_ENV_BYTES);
	return ~(((x & WARDEN_ENV_LOW7) + WARDEN_ENV_LOW7) | x | WARDEN_ENV_LOW7) &
	       WARDEN_ENV_HIGH;
}

/* Cheap prefilter: pack one byte whose bit j is set iff "LD" starts at byte
 * j (j = 0..7) of an 8-byte word. Both loader assignments begin with "LD",
 * so the hot scan only has to look for this two-byte prefix (two masks per
 * 8-byte word); the exact tail check runs out of line, only for candidates. */
static __always_inline __u64 env_pack_ld(__u64 word, __u64 next)
{
	__u64 l = env_eq_mask(word, 'L');
	__u64 d = env_eq_mask(word, 'D');
	__u64 m = l & ((d >> 8) | (env_eq_mask(next, 'D') << 56));
	__u64 v = (m >> 7) & 0x0101010101010101ULL;
	return (v * 0x0102040810204080ULL) >> 56;
}

/* Exact check for one candidate offset: read the pattern window and compare
 * it byte-for-byte. Failure to read is treated as hijacked (fail closed). */
static __always_inline int env_match_at(__u64 addr, __u64 j, __u64 span)
{
	if (j + 9 > span)
		return 0;
	__u8 buf[16] = {};
	if (j + 16 <= span) {
		if (bpf_probe_read_user(buf, sizeof(buf),
					(const void *)(addr + j)) < 0)
			return 1;
	} else if (j + 11 <= span) {
		if (bpf_probe_read_user(buf, 11,
					(const void *)(addr + j)) < 0)
			return 1;
	} else {
		if (bpf_probe_read_user(buf, 9,
					(const void *)(addr + j)) < 0)
			return 1;
	}
	if (buf[0] != 'L' || buf[1] != 'D' || buf[2] != '_')
		return 0;
	if (buf[3] == 'P' && buf[4] == 'R' && buf[5] == 'E' &&
	    buf[6] == 'L' && buf[7] == 'O' && buf[8] == 'A' &&
	    buf[9] == 'D' && buf[10] == '=')
		return 1;
	if (buf[3] == 'A' && buf[4] == 'U' && buf[5] == 'D' &&
	    buf[6] == 'I' && buf[7] == 'T' && buf[8] == '=')
		return 1;
	/* R19-T1-06: Preserve task taint when LD_LIBRARY_PATH= is present. */
	if (buf[3] == 'L' && buf[4] == 'I' && buf[5] == 'B' &&
	    buf[6] == 'R' && buf[7] == 'A' && buf[8] == 'R' &&
	    buf[9] == 'Y' && buf[10] == '_' && buf[11] == 'P' &&
	    buf[12] == 'A' && buf[13] == 'T' && buf[14] == 'H' &&
	    buf[15] == '=')
		return 1;
	return 0;
}

/* Exact tail check for one 8-byte word's "LD" candidate mask (bit i set iff
 * "LD" starts at byte i of the word at base+at). "LD" hits are rare, so this
 * byte-wise compare is off the hot path; keeping it in an out-of-line BPF
 * function lets the caller stay branchless and makes the verifier check this
 * body once instead of at every unrolled word. An empty mask or a word at or
 * past the scan region is a no-op. */
__attribute__((noinline))
int warden_env_check_word(__u64 base, __u64 mask, __u64 at, __u64 remain)
{
	if (!mask || at >= remain)
		return 0;
	__u64 addr = base + at;
	__u64 span = remain - at;
	for (int i = 0; i < 8; i++) {
		if (!(mask & (1ULL << i)))
			continue;
		if (env_match_at(addr, (__u64)i, span))
			return 1;
	}
	return 0;
}

/* Scan one 128-byte window: for each of its 16 words, prefilter "LD" hits
 * cheaply and hand the candidate mask to the out-of-line checker. */
static __always_inline __u64 env_scan_window(__u64 base, const __u64 *words,
					     __u64 remain)
{
	__u64 hit = 0;
#pragma clang loop unroll(full)
	for (int k = 0; k < (int)WARDEN_ENV_CHUNK_WORDS; k++)
		hit |= warden_env_check_word(base,
					     env_pack_ld(words[k], words[k + 1]),
					     (__u64)k * 8, remain);
	return hit;
}

static __always_inline bool bprm_env_has_hijack(struct linux_binprm *bprm)
{
	__u32 envc = BPF_CORE_READ(bprm, envc);
	if (envc == 0)
		return false;
	__u64 start = (__u64)BPF_CORE_READ(bprm, p);
	__u64 end = (__u64)BPF_CORE_READ(bprm, exec);
	if (end <= start)
		return true;
	__u64 total = end - start;
	if (total > WARDEN_ENV_SCAN_MAX)
		return true;
	/* Region shorter than one read window: read exactly `total` bytes and
	 * scan once. Kept outside the loop so the variable-size read cannot
	 * split states across chunk iterations. */
	if (total < WARDEN_ENV_READ) {
		__u64 words[WARDEN_ENV_WORDS] = {};
		if (bpf_probe_read_user(words, (__u32)total,
					(const void *)start) < 0)
			return true;
		return env_scan_window(start, words, total) != 0;
	}
	__u64 words[WARDEN_ENV_WORDS];
	__u64 off = 0;
#pragma clang loop unroll(disable)
	for (int chunk = 0; chunk < (int)WARDEN_ENV_SCAN_CHUNKS; chunk++) {
		if (off + WARDEN_ENV_READ > total)
			break;
		if (bpf_probe_read_user(words, WARDEN_ENV_READ,
					(const void *)(start + off)) < 0)
			return true;
		if (env_scan_window(start + off, words, total - off) != 0)
			return true;
		off += WARDEN_ENV_CHUNK;
	}
	/* Tail window: the last 136 bytes overlap the final full chunk and
	 * cover every remaining start position that can hold a 9-byte match. */
	__u64 tail = total - WARDEN_ENV_READ;
	if (bpf_probe_read_user(words, WARDEN_ENV_READ,
				(const void *)(start + tail)) < 0)
		return true;
	return env_scan_window(start + tail, words, WARDEN_ENV_READ) != 0;
}

SEC("lsm/bprm_committing_creds")
int BPF_PROG(warden_guard_bprm_commit, struct linux_binprm *bprm)
{
	__u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	if (tgid == 0)
		return 0;
	unsigned int unsafe_flags = BPF_CORE_READ(bprm, unsafe);
	struct file *bprm_file = BPF_CORE_READ(bprm, file);
	bool is_unsafe = ((unsafe_flags & (LSM_UNSAFE_NO_NEW_PRIVS | LSM_UNSAFE_PTRACE | LSM_UNSAFE_PTRACE_CAP)) != 0) ||
			 (bprm_file && classify_file_backing(bprm_file) != 0) ||
			 bprm_env_has_hijack(bprm);
	struct task_struct *task = bpf_get_current_task_btf();
	if (is_unsafe) {
		set_task_taint_for(task, tgid, WARDEN_TASK_TAINT_UNSAFE_EXEC);
	} else {
		__u32 *st = task ? bpf_task_storage_get(&guard_task_taint_storage, task, 0, 0) : NULL;
		if (st)
			*st = 0;
		bpf_map_delete_elem(&guard_task_taint, &tgid);
	}
	return 0;
}

SEC("lsm/task_alloc")
int BPF_PROG(warden_guard_task_alloc, struct task_struct *task, unsigned long clone_flags)
{
	__u32 parent_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	__u32 ptaint = get_current_task_taint(parent_tgid);
	if (ptaint != 0 && task) {
		/* MH-06: propagate to BOTH tx storage and the tgid fallback map so
		 * a failed task-storage allocation cannot launder the parent taint. */
		__u32 child_tgid = BPF_CORE_READ(task, tgid);
		set_task_taint_for(task, child_tgid, ptaint);
	}
	return 0;
}

SEC("lsm/task_prctl")
int BPF_PROG(warden_guard_task_prctl, int option, unsigned long arg2,
	     unsigned long arg3, unsigned long arg4, unsigned long arg5)
{
	if (option == PR_SET_MM && (arg2 == PR_SET_MM_EXE_FILE || arg2 == PR_SET_MM_MAP)) {
		__u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
		set_task_taint(tgid, WARDEN_TASK_TAINT_PR_MM_EXE);
		if (enforce_armed() && (pid_is_protected(tgid) || tgid == agent_self_tgid())) {
			/* EXT-04: Emit ringbuf telemetry on armed self-protection prctl deny. */
			struct warden_event *e = warden_reserve_event(WARDEN_SIGNAL);
			if (e) {
				__builtin_memset(e, 0, sizeof(*e));
				e->kind = WARDEN_SIGNAL;
				fill_actor(e);
				fill_exe_inode(e, false);
				e->target_pid = tgid;
				e->aux = (__u32)option;
				e->aux2 = 1u;
				count_submit(WARDEN_SIGNAL);
				bpf_ringbuf_submit(e, 0);
			}
			return -EPERM;
		}
	}
	return 0;
}

SEC("lsm/ptrace_access_check")
int BPF_PROG(warden_guard_ptrace_access, struct task_struct *child, unsigned int mode)
{
	if (!(mode & PTRACE_MODE_ATTACH))
		return 0;
	__u32 target = BPF_CORE_READ(child, tgid);
	__u32 self_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	__u32 agent_tgid = agent_self_tgid();
	if (target == 0 || target == self_tgid || (agent_tgid != 0 && self_tgid == agent_tgid))
		return 0;

	set_task_taint_for(child, target, WARDEN_TASK_TAINT_PTRACE_ATTACH);

	if (!enforce_armed())
		return 0;
	if (pid_is_protected(target) || target == agent_tgid) {
		/* EXT-04: Emit ringbuf telemetry on armed self-protection ptrace deny. */
		struct warden_event *e = warden_reserve_event(WARDEN_PTRACE);
		if (e) {
			__builtin_memset(e, 0, sizeof(*e));
			e->kind = WARDEN_PTRACE;
			fill_actor(e);
			fill_exe_inode(e, false);
			e->target_pid = target;
			e->aux = mode;
			e->aux2 = 1u;
			count_submit(WARDEN_PTRACE);
			bpf_ringbuf_submit(e, 0);
		}
		return -EPERM;
	}

	struct mm_struct *mm = child ? child->mm : NULL;
	struct file *exe = mm ? mm->exe_file : NULL;
	struct inode *exe_inode = exe ? exe->f_inode : NULL;
	if (exe_inode && bpf_inode_storage_get(&authorized_exe_storage, exe_inode, 0, 0))
		return -EPERM;

	return 0;
}

SEC("lsm/bpf_map")
int BPF_PROG(warden_guard_bpf_map, struct bpf_map *map, fmode_t fmode)
{
	if (!map || !(fmode & FMODE_WRITE))
		return 0;
	__u32 map_id = BPF_CORE_READ(map, id);
	if (!bpf_map_lookup_elem(&warden_owned_maps, &map_id))
		return 0;
	__u32 self_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	__u32 agent_tgid = agent_self_tgid();
	/* H-04: Fail CLOSED when CFG_AGENT_TGID is unset (for example a PID
	 * namespace identity-resolution failure): Warden cannot prove the writer is
	 * itself, so foreign writes to Warden-owned maps are denied rather than
	 * silently permitted. Only a registered Warden TGID is exempt. */
	if (agent_tgid != 0 && self_tgid == agent_tgid)
		return 0;

	struct warden_event *e = warden_reserve_event(WARDEN_BPFLOAD);
	if (e) {
		__builtin_memset(e, 0, sizeof(*e));
		e->kind = WARDEN_BPFLOAD;
		fill_actor(e);
		fill_exe_inode(e, false);
		e->aux = BPF_MAP_UPDATE_ELEM;
		/* BPFLOAD aux2 is `enum bpf_prog_type`; a map write has no program type,
		 * so emit UNSPEC (0) rather than mislabelling the map id as a prog type. */
		e->aux2 = 0;
		count_submit(WARDEN_BPFLOAD);
		bpf_ringbuf_submit(e, 0);
	}
	/* W8-HI-01 / H-04: Block foreign write access to Warden's own BPF maps
	 * (even in observe/shadow mode), including when agent_tgid is not yet
	 * registered or could not be resolved. */
	return -EPERM;
}

/* ── W6-01: lsm/task_kill: block unauthorized fatal/stop signals to Warden/protected pids ── */
/*
 * int task_kill(struct task_struct *p, struct kernel_siginfo *info,
 *               int sig, const struct cred *cred)
 *
 * Closes the takedown gap where `kprobe/security_task_kill` could only observe
 * a kill-loop that trips systemd's StartLimitBurst=8 and detaches every BPF
 * link. Anti-lockout guarantees:
 *   - sig <= 0 (liveness probes) and kernel-generated signals (OOM/force_sig,
 *     info < 4096) are never blocked.
 *   - SIGHUP (1, ExecReload), SIGCHLD (17), SIGCONT (18), SIGWINCH (28) are
 *     never blocked so `systemctl reload warden` and benign job control work.
 *   - Self-signals, signals from Warden itself, and signals from host PID 1
 *     (init/systemd — root-namespace tgid, unspoofable from containers) are
 *     always allowed so `systemctl stop warden` and host shutdown never hang.
 */
SEC("lsm/task_kill")
int BPF_PROG(warden_guard_task_kill, struct task_struct *p,
	     struct kernel_siginfo *info, int sig, const struct cred *cred)
{
	if (!p || sig <= 0 || (unsigned long)info < 4096UL)
		return 0;
	if (sig == 1 || sig == 17 || sig == 18 || sig == 28)
		return 0;
	if (!enforce_armed())
		return 0;

	__u32 target = BPF_CORE_READ(p, tgid);
	__u32 agent_tgid = agent_self_tgid();
	if (target == 0)
		return 0;
	/* H-04: task_kill is host-wide and must fail SAFE when Warden's own TGID
	 * is unset. Agent identity is unknown in a reset/teardown window, so an
	 * unset agent_tgid may only deny targets explicitly registered in
	 * protected_pids; it must never turn every kill in the system into
	 * -EPERM. When identity is known, Warden's own TGID is protected too. */
	if (!pid_is_protected(target) &&
	    (agent_tgid == 0 || target != agent_tgid))
		return 0;

	__u32 self_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	if (self_tgid == target || self_tgid == agent_tgid || self_tgid == 1)
		return 0;

	/* EXT-04: Emit ringbuf telemetry on armed self-protection kill deny. */
	struct warden_event *e = warden_reserve_event(WARDEN_SIGNAL);
	if (e) {
		__builtin_memset(e, 0, sizeof(*e));
		e->kind = WARDEN_SIGNAL;
		fill_actor(e);
		fill_exe_inode(e, false);
		e->target_pid = target;
		e->aux = (__u32)sig;
		e->aux2 = 1u;
		count_submit(WARDEN_SIGNAL);
		bpf_ringbuf_submit(e, 0);
	}
	return -EPERM;
}

/* ── W6-02 / MH-03: lsm/bpf & lsm/netlink_send anti-bypass guards ── */
/*
 * Complements `lsm/bpf_map`: stops a foreign CAP_BPF/CAP_SYS_ADMIN process from
 * detaching or replacing active BPF links/programs (`BPF_LINK_DETACH`,
 * `BPF_LINK_UPDATE`, `BPF_PROG_DETACH`, and `BPF_PROG_ATTACH` with
 * `BPF_F_REPLACE`) and from detaching Warden's XDP shield through rtnetlink
 * (`RTM_NEWLINK`/`RTM_SETLINK` containing `IFLA_XDP`) while Warden enforcement
 * is armed. Read-only inspection commands are never blocked, and Warden itself
 * (`agent_tgid`) is exempt. Host PID 1 is deliberately NOT an unconditional
 * exemption here: a compromised init could otherwise strip the shield.
 *
 * Kernel ABI: Linux < 7.0 calls this hook with 3 arguments (`cmd`, `attr`,
 * `size`). Linux >= 7.0 added a 4th `bool kernel` argument distinguishing
 * kernel-originated BPF syscalls (for example `bpf_sys_bpf`); those callers
 * must not be blocked by a userspace-policy guard. Both programs are compiled
 * into the object and userspace selects the matching prototype from host BTF.
 */
struct warden_bpf_attach_attr {
	__u32 target_fd;
	__u32 attach_bpf_fd;
	__u32 attach_type;
	__u32 attach_flags;
};

static __always_inline bool bpf_attach_is_replace(union bpf_attr *attr)
{
	__u32 attach_flags = 0;
	if (!attr)
		return true; /* malformed request; fail closed while armed */
	if (bpf_probe_read_kernel(&attach_flags, sizeof(attach_flags),
				  (const void *)((const char *)attr +
				  __builtin_offsetof(struct warden_bpf_attach_attr,
						     attach_flags))) < 0)
		return true;
	return (attach_flags & BPF_F_REPLACE) != 0;
}

static __always_inline int guard_bpf_detach_or_freeze(int cmd, union bpf_attr *attr)
{
	/* W6-02 / W7-02 / MH-03: Gate BPF link/prog detach, replace-attach, and
	 * map freezing. */
	bool replace_attach =
		cmd == BPF_PROG_ATTACH && bpf_attach_is_replace(attr);
	if (cmd != BPF_LINK_DETACH && cmd != BPF_LINK_UPDATE &&
	    cmd != BPF_PROG_DETACH && cmd != BPF_MAP_FREEZE &&
	    !replace_attach)
		return 0;

	__u32 agent_tgid = agent_self_tgid();
	__u32 self_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	if (agent_tgid != 0 && self_tgid == agent_tgid)
		return 0;

	/* W7-02: Emit telemetry even in observe/shadow mode so foreign detach/freeze
	 * attempts are visible without breaking third-party BPF daemons when unarmed. */
	if (sensor_emitting(CFG_BPF_EMIT)) {
		struct warden_event *e = warden_reserve_event(WARDEN_BPFLOAD);
		if (e) {
			__builtin_memset(e, 0, sizeof(*e));
			e->kind = WARDEN_BPFLOAD;
			fill_actor(e);
			fill_exe_inode(e, false);
			e->aux = cmd;
			e->aux2 = replace_attach ? 1u : 0u;
			count_submit(WARDEN_BPFLOAD);
			bpf_ringbuf_submit(e, 0);
		}
	}
	if (!enforce_armed())
		return 0;
	return -EPERM;
}

SEC("lsm/bpf")
int BPF_PROG(warden_guard_bpf, int cmd, union bpf_attr *attr, unsigned int size)
{
	return guard_bpf_detach_or_freeze(cmd, attr);
}

SEC("lsm/bpf")
int BPF_PROG(warden_guard_bpf_kernel, int cmd, union bpf_attr *attr,
	     unsigned int size, bool kernel)
{
	if (kernel)
		return 0;
	return guard_bpf_detach_or_freeze(cmd, attr);
}

/* Local UAPI route-netlink mirrors so the parser does not depend on the host
 * BTF header carrying these userspace message definitions. */
struct warden_nlmsghdr {
	__u32 nlmsg_len;
	__u16 nlmsg_type;
	__u16 nlmsg_flags;
	__u32 nlmsg_seq;
	__u32 nlmsg_pid;
};

struct warden_rtattr {
	__u16 rta_len;
	__u16 rta_type;
};

static __always_inline bool warden_netlink_msg_has_xdp(const unsigned char *data,
							__u32 len)
{
	if (!data || len < WARDEN_NLMSG_HDRLEN)
		return false;
	__u32 off = 0;
	bool msgs_done = false;
	bool malformed = false;
#pragma clang loop unroll(disable)
	for (int mi = 0; mi < 64; mi++) {
		if (off >= len) {
			msgs_done = true;
			break;
		}
		if (len - off < WARDEN_NLMSG_HDRLEN) {
			malformed = true;
			break;
		}
		struct warden_nlmsghdr nlh = {};
		if (bpf_probe_read_kernel(&nlh, sizeof(nlh), data + off) < 0) {
			malformed = true;
			break;
		}
		__u32 mlen = nlh.nlmsg_len;
		if (mlen < WARDEN_NLMSG_HDRLEN || mlen > len - off) {
			malformed = true;
			break;
		}
		if ((nlh.nlmsg_type == WARDEN_RTM_NEWLINK ||
		     nlh.nlmsg_type == WARDEN_RTM_SETLINK) &&
		    mlen >= WARDEN_NLMSG_HDRLEN + WARDEN_IFINFOMSG_LEN) {
			__u32 aoff = WARDEN_NLMSG_HDRLEN + WARDEN_IFINFOMSG_LEN;
			bool attrs_done = false;
			bool attrs_malformed = false;
#pragma clang loop unroll(disable)
			for (int ai = 0; ai < 64; ai++) {
				if (aoff >= mlen) {
					attrs_done = true;
					break;
				}
				if (mlen - aoff < sizeof(struct warden_rtattr)) {
					attrs_malformed = true;
					break;
				}
				struct warden_rtattr rta = {};
				if (bpf_probe_read_kernel(&rta, sizeof(rta),
							  data + off + aoff) < 0) {
					attrs_malformed = true;
					break;
				}
				__u16 alen = rta.rta_len;
				__u16 atype = rta.rta_type & WARDEN_NLA_TYPE_MASK;
				if (alen < sizeof(struct warden_rtattr)) {
					attrs_malformed = true;
					break;
				}
				if (atype == WARDEN_IFLA_XDP)
					return true;
				__u32 step = ((__u32)alen + 3u) & ~3u;
				if (step > mlen - aoff) {
					attrs_malformed = true;
					break;
				}
				aoff += step;
			}
			/* More than 64 attributes in one link-config request is not a
			 * shape the route parser handles benignly; fail closed. */
			if (!attrs_done && !attrs_malformed)
				return true;
			if (attrs_malformed)
				malformed = true;
		}
		if (malformed)
			break;
		__u32 mstep = (mlen + 3u) & ~3u;
		if (mstep == 0 || mstep > len - off) {
			malformed = true;
			break;
		}
		off += mstep;
	}
	if (!msgs_done && !malformed)
		return true; /* too many messages to inspect: fail closed */
	if (malformed)
		return true; /* malformed/unreadable netlink message: fail closed */
	return false;
}

SEC("lsm/netlink_send")
int BPF_PROG(warden_guard_netlink_send, struct sock *sk, struct sk_buff *skb)
{
	if (!sk || !skb)
		return 0;
	if (BPF_CORE_READ(sk, sk_protocol) != 0) /* NETLINK_ROUTE */
		return 0;
	__u32 data_len = BPF_CORE_READ(skb, data_len);
	bool suspicious = false;
	if (data_len != 0) {
		/* Nonlinear sk_buff payload cannot be linearly scanned via skb->data;
		 * fail closed for non-Warden actors when armed. */
		suspicious = true;
	} else {
		__u32 len = BPF_CORE_READ(skb, len);
		unsigned char *data = BPF_CORE_READ(skb, data);
		suspicious = warden_netlink_msg_has_xdp(data, len);
	}
	if (!suspicious)
		return 0;
	__u32 self_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	__u32 agent_tgid = agent_self_tgid();
	if (agent_tgid != 0 && self_tgid == agent_tgid)
		return 0;
	if (!enforce_armed())
		return 0;
	return -EPERM;
}

/* W8-HI-04: Dedicated mount/umount guard that denies all non-Warden actors
 * (ignoring allow_root / authorized_uid == 0) whenever an inode or ancestor
 * directory is guarded and enforcement is armed. */
static __attribute__((noinline)) int guard_mount_inode_slow(struct inode *inode);

static __always_inline int guard_mount_inode(struct inode *inode)
{
	return guard_mount_inode_slow(inode);
}

static __attribute__((noinline)) int guard_mount_inode_slow(struct inode *inode)
{
	if (!inode)
		return 0;
	struct warden_inode_key key = {};
	key.ino = (__u64)BPF_CORE_READ(inode, i_ino);
	key.dev = (__u64)BPF_CORE_READ(inode, i_sb, s_dev);
	if (key.ino == 0)
		return 0;
	/* RC7-091 / W8-HI-04: inode-storage first so Btrfs subvolume and OverlayFS
	 * backing inodes resolve regardless of `s_dev`, then the hash fallback. */
	struct warden_guard_policy *pol =
		bpf_inode_storage_get(&guarded_inode_storage, inode, 0, 0);
	if (!pol) {
		pol = bpf_map_lookup_elem(&guarded_inodes, &key);
		if (!pol)
			return 0;
	}
	if (pol->deny_intents == 0 && (pol->flags & WARDEN_GUARD_DIR_NO_RENAME) == 0)
		return 0;
	__u32 armed = enforce_armed();
	volatile int verdict = 0;
	if (armed)
		verdict = -EPERM;
	if (sensor_emitting(CFG_ACCESS_EMIT)) {
		struct warden_event *e = warden_reserve_event(WARDEN_ACCESS);
		if (e) {
			__builtin_memset(e, 0, sizeof(*e));
			e->kind = WARDEN_ACCESS;
			fill_actor(e);
			fill_exe_inode(e, false);
			e->aux = WARDEN_ACCESS_MOUNT;
			e->aux2 = (WARDEN_INTENT_WRITE & 0xF)
				| WARDEN_ACCESS_WOULD_DENY
				| (armed ? WARDEN_ACCESS_DENIED : 0)
				| (pol->flags & WARDEN_GUARD_ALLOW_ROOT
					   ? WARDEN_ACCESS_ALLOW_ROOT
					   : 0);
			e->cap_old = key.dev;
			e->cap_new = key.ino;
			e->target_pid = pol->authorized_uid;
			count_submit(WARDEN_ACCESS);
			bpf_ringbuf_submit(e, 0);
		}
	}
	if (verdict < 0)
		return -EPERM;
	return 0;
}

/* Walk the mounted dentry and its ancestors (bounded to 16 levels so the
 * verifier can bound the loop) stopping at the root dentry. Every non-Warden
 * actor reaching this guard is unauthorized. */
static __always_inline int guard_mount_dentry(struct dentry *dentry)
{
	if (!dentry)
		return 0;
	struct dentry *cur = dentry;
#pragma clang loop unroll(disable)
	for (int i = 0; i < 16; i++) {
		if (!cur)
			return 0;
		struct inode *inode = cur->d_inode;
		int r = guard_mount_inode(inode);
		if (r)
			return r;
		struct dentry *parent = cur->d_parent;
		if (!parent || parent == cur)
			return 0;
		cur = parent;
	}
	/* R13-M-01: 16-level walk truncated before reaching root; fail closed when armed. */
	return enforce_armed() ? -EPERM : 0;
}

SEC("lsm/sb_mount")
int BPF_PROG(warden_guard_sb_mount, const char *dev_name, const struct path *path,
	     const char *type, unsigned long flags)
{
	if (!path)
		return 0;
	__u32 self_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	__u32 agent_tgid = agent_self_tgid();
	if (agent_tgid != 0 && self_tgid == agent_tgid)
		return 0;
	struct dentry *dentry = path->dentry;
	return guard_mount_dentry(dentry);
}

SEC("lsm/move_mount")
int BPF_PROG(warden_guard_move_mount, const struct path *from_path,
	     const struct path *to_path)
{
	__u32 self_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	__u32 agent_tgid = agent_self_tgid();
	if (agent_tgid != 0 && self_tgid == agent_tgid)
		return 0;
	/* Check BOTH ends of the move, matching warden_guard_sb_pivotroot. A
	 * guarded mount can be detached/moved to an unguarded destination via
	 * open_tree() + move_mount(); inspecting only to_path misses that. */
	if (from_path) {
		int ret = guard_mount_dentry(from_path->dentry);
		if (ret)
			return ret;
	}
	if (to_path) {
		int ret = guard_mount_dentry(to_path->dentry);
		if (ret)
			return ret;
	}
	return 0;
}

static __always_inline int guard_mount_dentry_probe(struct dentry *dentry)
{
	if (!dentry)
		return 0;
	struct dentry *cur = dentry;
#pragma clang loop unroll(disable)
	for (int i = 0; i < 16; i++) {
		if (!cur)
			return 0;
		struct inode *inode = BPF_CORE_READ(cur, d_inode);
		int r = guard_mount_inode(inode);
		if (r)
			return r;
		struct dentry *parent = BPF_CORE_READ(cur, d_parent);
		if (!parent || parent == cur)
			return 0;
		cur = parent;
	}
	return enforce_armed() ? -EPERM : 0;
}

SEC("lsm/sb_umount")
int BPF_PROG(warden_guard_sb_umount, struct vfsmount *mnt, int flags)
{
	if (!mnt)
		return 0;
	__u32 self_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	__u32 agent_tgid = agent_self_tgid();
	if (agent_tgid != 0 && self_tgid == agent_tgid)
		return 0;
	struct dentry *root = mnt->mnt_root;
	int ret = guard_mount_dentry(root);
	if (ret)
		return ret;
	/* R16-M-05 / R17-T1-03: Also inspect mnt->mnt_mountpoint (the directory
	 * this mount is mounted over) using CO-RE field existence guards and
	 * scalar arithmetic so verifiers never reject PTR_TO_BTF_ID subtraction. */
	if (bpf_core_field_exists(((struct mount *)0)->mnt) &&
	    bpf_core_field_exists(((struct mount *)0)->mnt_mountpoint)) {
		unsigned long mnt_addr = (unsigned long)mnt;
		unsigned long off = bpf_core_field_offset(struct mount, mnt);
		if (mnt_addr > off) {
			const struct mount *real_mnt =
				(const struct mount *)(mnt_addr - off);
			struct dentry *mp = BPF_CORE_READ(real_mnt, mnt_mountpoint);
			if (mp && mp != root)
				return guard_mount_dentry_probe(mp);
		}
	}
	return 0;
}

/* ── W6-03: lsm/sb_pivotroot: block pivot_root involving guarded host paths ── */
SEC("lsm/sb_pivotroot")
int BPF_PROG(warden_guard_sb_pivotroot, const struct path *old_path,
	     const struct path *new_path)
{
	__u32 self_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	__u32 agent_tgid = agent_self_tgid();
	if (agent_tgid != 0 && self_tgid == agent_tgid)
		return 0;
	if (old_path) {
		struct dentry *old_dentry = old_path->dentry;
		int ret = guard_mount_dentry(old_dentry);
		if (ret)
			return ret;
	}
	if (new_path) {
		struct dentry *new_dentry = new_path->dentry;
		int ret = guard_mount_dentry(new_dentry);
		if (ret)
			return ret;
	}
	return 0;
}

/* ── W6-04: lsm/inode_setxattr & lsm/inode_removexattr: guard security xattrs ── */
/*
 * Linux 5.15+ passes `(struct user_namespace * | struct mnt_idmap *, struct dentry *, ...)`.
 * Using `void *idmap` for arg 1 keeps a single 6-arg/3-arg CO-RE prototype valid
 * across both Linux 5.15 LTS and Linux 6.3+ idmapped kernels.
 */
/* Linux >= 5.12 (user_namespace * / mnt_idmap *, dentry *, name, value, size, flags) */
SEC("lsm/inode_setxattr")
int BPF_PROG(warden_guard_inode_setxattr, void *idmap, struct dentry *dentry,
	     const char *name, const void *value, size_t size, int flags)
{
	if (!dentry)
		return 0;
	struct inode *inode = dentry->d_inode;
	return guard_inode(inode, WARDEN_INTENT_WRITE, WARDEN_ACCESS_SETATTR);
}

/* W7-03: Linux < 5.12 legacy 5-arg prototype (dentry *, name, value, size, flags).
 * Selected automatically by userspace via host BTF `bpf_lsm_inode_setxattr` inspection. */
SEC("lsm/inode_setxattr")
int BPF_PROG(warden_guard_inode_setxattr_legacy, struct dentry *dentry,
	     const char *name, const void *value, size_t size, int flags)
{
	if (!dentry)
		return 0;
	struct inode *inode = dentry->d_inode;
	return guard_inode(inode, WARDEN_INTENT_WRITE, WARDEN_ACCESS_SETATTR);
}

/* Linux >= 5.12 (user_namespace * / mnt_idmap *, dentry *, name) */
SEC("lsm/inode_removexattr")
int BPF_PROG(warden_guard_inode_removexattr, void *idmap, struct dentry *dentry,
	     const char *name)
{
	if (!dentry)
		return 0;
	struct inode *inode = dentry->d_inode;
	return guard_inode(inode, WARDEN_INTENT_WRITE, WARDEN_ACCESS_SETATTR);
}

/* W7-03: Linux < 5.12 legacy 2-arg prototype (dentry *, name).
 * Selected automatically by userspace via host BTF `bpf_lsm_inode_removexattr` inspection. */
SEC("lsm/inode_removexattr")
int BPF_PROG(warden_guard_inode_removexattr_legacy, struct dentry *dentry,
	     const char *name)
{
	if (!dentry)
		return 0;
	struct inode *inode = dentry->d_inode;
	return guard_inode(inode, WARDEN_INTENT_WRITE, WARDEN_ACCESS_SETATTR);
}

/* ── W6-05: lsm/file_ioctl: block mutating chattr/reflink ioctls on guarded files ── */
SEC("lsm/file_ioctl")
int BPF_PROG(warden_guard_file_ioctl, struct file *file, unsigned int cmd,
	     unsigned long arg)
{
	if (!file)
		return 0;
	/* Only gate attribute-mutating and copy-on-write reflink ioctls so benign
	 * read-only/TTY/descriptor ioctls (TCGETS, FIONREAD, FS_IOC_GETFLAGS)
	 * never incur false denials. */
	if (cmd != 0x40086602U /* FS_IOC_SETFLAGS (64-bit) */ &&
	    cmd != 0x40046602U /* FS_IOC_SETFLAGS (32-bit) */ &&
	    cmd != 0x401c5820U /* FS_IOC_FSSETXATTR */ &&
	    cmd != WARDEN_FICLONE &&
	    cmd != WARDEN_FICLONERANGE &&
	    cmd != WARDEN_FIDEDUPERANGE &&
	    cmd != 0x40806685U /* FS_IOC_ENABLE_VERITY */)
		return 0;
	struct inode *inode = file->f_inode;
	int ret = guard_inode(inode, WARDEN_INTENT_WRITE, WARDEN_ACCESS_SETATTR);
	if (ret < 0)
		return ret;

	/* MH-05: FICLONE/FICLONERANGE operate on `file` as the destination and
	 * take the source fd via `arg`; a source guarded for READ must be checked
	 * too, or a pre-opened guarded fd could be cloned into an unguarded file.
	 * FIDEDUPERANGE is called on the source file and names destination fds in
	 * its info[] array. */
	if (cmd == WARDEN_FICLONE) {
		int sret = guard_fd_inode((int)arg, WARDEN_INTENT_READ,
					  WARDEN_ACCESS_SETATTR, 0);
		if (sret < 0)
			return sret;
	} else if (cmd == WARDEN_FICLONERANGE) {
		/* R43-T1-01: FICLONERANGE reads struct file_clone_range from user
		 * memory again in copy_from_user() AFTER lsm/file_ioctl (double-fetch
		 * TOCTOU). Fail closed unconditionally while armed (non-agent). */
		__u32 self_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
		__u32 agent_tgid = agent_self_tgid();
		if (enforce_armed() && (agent_tgid == 0 || self_tgid != agent_tgid))
			return -EPERM;
		/* struct file_clone_range { __s64 src_fd; ... } */
		__s64 src_fd = -1;
		if (bpf_probe_read_user(&src_fd, sizeof(src_fd),
					(const void *)(unsigned long)arg) != 0)
			return enforce_armed() ? -EPERM : 0;
		int sret = guard_fd_inode((int)src_fd, WARDEN_INTENT_READ,
					  WARDEN_ACCESS_SETATTR, 0);
		if (sret < 0)
			return sret;
	} else if (cmd == WARDEN_FIDEDUPERANGE) {
		/* R43-T1-01: FIDEDUPERANGE is subject to the same user-pointer
		 * double-fetch TOCTOU before copy_from_user(). Fail closed while armed. */
		__u32 self_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
		__u32 agent_tgid = agent_self_tgid();
		if (enforce_armed() && (agent_tgid == 0 || self_tgid != agent_tgid))
			return -EPERM;
		int sret = guard_inode(inode, WARDEN_INTENT_READ,
				       WARDEN_ACCESS_SETATTR);
		if (sret < 0)
			return sret;
		struct warden_dedupe_range_hdr hdr = {};
		if (bpf_probe_read_user(&hdr, sizeof(hdr),
					(const void *)(unsigned long)arg) != 0)
			return enforce_armed() ? -EPERM : 0;
		__u32 count = (__u32)hdr.dest_count;
		if (count > WARDEN_DEDUPE_MAX_SCAN) {
			/* The kernel rejects >PAGE_SIZE requests itself; on
			 * a >4KiB-page host, fail closed while armed rather
			 * than skip destinations we cannot scan. */
			if (enforce_armed())
				return -EPERM;
			count = WARDEN_DEDUPE_MAX_SCAN;
		}
#pragma clang loop unroll(disable)
		for (__u32 i = 0; i < count; i++) {
			__s64 dest_fd = -1;
			const void *p =
				(const void *)((unsigned long)arg +
				WARDEN_DEDUPE_HDR_LEN +
				(unsigned long)i * WARDEN_DEDUPE_INFO_LEN);
			if (bpf_probe_read_user(&dest_fd, sizeof(dest_fd), p) < 0)
				return enforce_armed() ? -EPERM : 0;
			int dret = guard_fd_inode((int)dest_fd, WARDEN_INTENT_WRITE,
						  WARDEN_ACCESS_SETATTR, i);
			if (dret < 0)
				return dret;
		}
	}
	return 0;
}

static __always_inline bool egress_containment_armed(void);

SEC("lsm/socket_create")
int BPF_PROG(warden_guard_socket_create, int family, int type, int protocol, int kern)
{
	if (kern)
		return 0;
	/* W8-02 / MH-04: During host egress containment, block AF_PACKET, AF_XDP (44),
	 * AF_VSOCK (40), and IPv4/IPv6 SOCK_RAW (3) so privileged tasks cannot bypass
	 * cgroup egress hooks. */
	bool raw_or_packet =
		(family == AF_PACKET) ||
		(family == 44 /* AF_XDP */) ||
		(family == AF_VSOCK) ||
		((family == AF_INET || family == AF_INET6) && ((type & 0xf) == 3 /* SOCK_RAW */));
	if (raw_or_packet && egress_containment_armed()) {
		__u32 self_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
		__u32 agent_tgid = agent_self_tgid();
		if (agent_tgid != 0 && self_tgid == agent_tgid)
			return 0;
		asm volatile("" ::: "memory");
		return -EPERM;
	}
	return 0;
}

/* MH-04: Sockets created BEFORE containment was armed never hit socket_create.
 * Re-check the already-open raw/packet/XDP/VSOCK socket on every sendmsg so a
 * pre-armed descriptor cannot keep bypassing cgroup egress enforcement. */
SEC("lsm/socket_sendmsg")
int BPF_PROG(warden_guard_socket_sendmsg, struct socket *sock,
	     struct msghdr *msg, int size)
{
	if (!sock || !egress_containment_armed())
		return 0;
	struct sock *sk = BPF_CORE_READ(sock, sk);
	if (!sk)
		return 0;
	int family = (int)BPF_CORE_READ(sk, __sk_common.skc_family);
	int stype = (int)BPF_CORE_READ(sock, type) & 0xf;
	bool raw_or_packet =
		(family == AF_PACKET) ||
		(family == 44 /* AF_XDP */) ||
		(family == AF_VSOCK) ||
		((family == AF_INET || family == AF_INET6) && stype == 3 /* SOCK_RAW */);
	if (!raw_or_packet)
		return 0;
	__u32 self_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	__u32 agent_tgid = agent_self_tgid();
	if (agent_tgid != 0 && self_tgid == agent_tgid)
		return 0;
	asm volatile("" ::: "memory");
	return -EPERM;
}

SEC("lsm/ptrace_traceme")
int BPF_PROG(warden_guard_ptrace_traceme, struct task_struct *parent)
{
	if (!enforce_armed())
		return 0;
	__u32 self_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	if (self_tgid != 0 && (pid_is_protected(self_tgid) || self_tgid == agent_self_tgid()))
		return -EPERM;
	return 0;
}

SEC("lsm/file_receive")
int BPF_PROG(warden_on_file_receive, struct file *file)
{
	if (!file)
		return 0;

	/* W8-03: Enforce guarded-inode policy when an open FD is transferred over
	 * SCM_RIGHTS so unauthorized recipients cannot acquire a guarded file FD
	 * even before read/write (mode-matched to avoid false denials on O_RDONLY). */
	struct inode *inode = file->f_inode;
	if (inode) {
		fmode_t mode = BPF_CORE_READ(file, f_mode);
		__u32 intent = 0;
		if (mode & FMODE_READ)
			intent |= WARDEN_INTENT_READ;
		if (mode & FMODE_WRITE)
			intent |= WARDEN_INTENT_WRITE;
		if (mode & FMODE_EXEC)
			intent |= WARDEN_INTENT_EXEC;
		if (intent == 0)
			intent = WARDEN_INTENT_READ;
		int ret = guard_inode(inode, intent, WARDEN_ACCESS_OPEN);
		if (ret)
			return ret;
	}

	if (!sensor_emitting(CFG_BPF_EMIT))
		return 0;
	const unsigned char *dname = BPF_CORE_READ(file, f_path.dentry, d_name.name);
	__u32 dlen = BPF_CORE_READ(file, f_path.dentry, d_name.len);
	if (!dname || dlen < 10)
		return 0;
	char buf[22] = {};
	bpf_probe_read_kernel_str(buf, sizeof(buf), dname);
	bool is_uring =
		(buf[0] == '[' && buf[1] == 'i' && buf[2] == 'o' && buf[3] == '_' &&
		 buf[4] == 'u' && buf[5] == 'r' && buf[6] == 'i' && buf[7] == 'n' &&
		 buf[8] == 'g' && buf[9] == ']') ||
		(buf[0] == 'a' && buf[1] == 'n' && buf[2] == 'o' && buf[3] == 'n' &&
		 buf[4] == '_' && buf[5] == 'i' && buf[6] == 'n' && buf[7] == 'o' &&
		 buf[8] == 'd' && buf[9] == 'e' &&
		 buf[10] == ':' && buf[11] == '[' && buf[12] == 'i' && buf[13] == 'o' &&
		 buf[14] == '_' && buf[15] == 'u' && buf[16] == 'r' && buf[17] == 'i' &&
		 buf[18] == 'n' && buf[19] == 'g' && buf[20] == ']');
	if (!is_uring)
		return 0;
	struct warden_event *e = warden_reserve_event(WARDEN_BPFLOAD);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_BPFLOAD;
	fill_actor(e);
	fill_exe_inode(e, false);
	__builtin_memcpy(e->filename, "io_uring_fd_receive", 20);
	count_submit(WARDEN_BPFLOAD);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("lsm/file_permission")
int BPF_PROG(warden_guard_file_permission, struct file *file, int mask)
{
	if (mask == 0)
		return 0;
	if (!file)
		return 0;

	struct inode *inode = file->f_inode;

	__u32 intent = 0;
	if (mask & MAY_READ)
		intent |= WARDEN_INTENT_READ;
	if (mask & (MAY_WRITE | MAY_APPEND))
		intent |= WARDEN_INTENT_WRITE;
	if (mask & MAY_EXEC)
		intent |= WARDEN_INTENT_EXEC;

	return guard_inode(inode, intent, WARDEN_ACCESS_PERMISSION);
}

/* ═══════════════════════════════════════════════════════════════════════════
 * Phase 7 — cgroup egress enforcement (EXACT DESTINATION, SHADOW BY DEFAULT)
 * ═══════════════════════════════════════════════════════════════════════════
 *
 * This is the first Warden primitive that can refuse an outbound operation.
 * Three independent switches all have to be on before anything is denied:
 *
 *   1. the cgroup program must be ATTACHED — userspace only attaches when
 *      `[egress] enabled = true` AND a test cgroup path was supplied. The
 *      shipped config leaves it off; a plain config knob cannot attach a hook.
 *   2. the `CFG_EGRESS_ARM` slot must be 1 — it is 0 (SHADOW) in every default
 *      map, so even an attached program only COUNTS would-denies, never denies.
 *   3. a matching exact `(family, protocol, addr, port)` DENY rule must be in
 *      `egress_policy`. No rule ⇒ allow, one hash miss on the hot path.
 *
 * Why cgroup/sock_addr and not a firewall or an LSM hook: this is the choke
 * point that sees the *intended destination* of connect(2)/sendmsg(2) before the
 * route is chosen, it is namespaced to one cgroup (so a test cgroup can be
 * denied without touching the host), and it is a genuine deny primitive — a
 * non-zero return makes the syscall fail with that errno. It is deliberately
 * NOT a packet filter: it cannot see DNS names, TLS SNI after encryption, or
 * QUIC, and those limits are stated in the Phase 10 docs rather than guessed at
 * from a port number.
 *
 * Byte order is a contract here. The verifier implements a read of
 * `ctx->user_port` as a direct load of `sockaddr_in.sin_port` and a read of
 * `ctx->user_ip4` as `sockaddr_in.sin_addr` (see net/core/filter.c,
 * sock_addr_is_accessible / sock_addr_convert_ctx_access) — i.e. NETWORK byte
 * order. We copy those bytes verbatim into `warden_egress_key`, and the Rust
 * userspace writer mirrors them with `IpAddr::octets()` and `u16::to_be()`.
 * No byte-order conversion happens in the kernel, so the two sides agree on
 * one encoding and a rule either matches exactly or does not match at all.
 */

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, WARDEN_EGRESS_POLICY_MAX);
	__type(key, struct warden_egress_key);
	__type(value, struct warden_egress_rule);
} egress_policy SEC(".maps");

/* Phase 1 V3: LPM_TRIE subnet + multi-cgroup + TTL-expiring egress policy maps.
 * BPF_F_NO_PREALLOC is mandatory for BPF_MAP_TYPE_LPM_TRIE on Linux. */
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, WARDEN_EGRESS_LPM_MAX);
	__type(key, struct warden_lpm_v4_key);
	__type(value, struct warden_lpm_rule);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} egress_lpm_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, WARDEN_EGRESS_LPM_MAX);
	__type(key, struct warden_lpm_v6_key);
	__type(value, struct warden_lpm_rule);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} egress_lpm_v6 SEC(".maps");

/* R30-T1-01: Exact-match covering-prefix companion hash maps for egress_lpm_v4/v6.
 * Linux BPF_MAP_TYPE_LPM_TRIE lookup ignores key->prefixlen, so fallback walks
 * must query exact (cgroup_be, prefixlen, masked_addr) keys here. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, WARDEN_EGRESS_LPM_MAX);
	__type(key, struct warden_lpm_v4_key);
	__type(value, struct warden_lpm_rule);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} egress_cov_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, WARDEN_EGRESS_LPM_MAX);
	__type(key, struct warden_lpm_v6_key);
	__type(value, struct warden_lpm_rule);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} egress_cov_v6 SEC(".maps");

/* Phase 2 V3: Socket-cookie -> process identity correlation map & dedicated
 * wire-metadata ring buffer (isolated from host `events` ring). */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, WARDEN_SOCK_CTX_MAX);
	__type(key, __u64);
	__type(value, struct warden_sock_ctx);
} sock_proc_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, WARDEN_WIRE_RING_BYTES);
} wire_meta_ring SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, WARDEN_WIRE_STATS);
	__type(key, __u32);
	__type(value, __u64);
} wire_meta_stats SEC(".maps");

/* Bounded LRU table correlating outbound DNS questions `(cgroup, client_port,
 * server_addr, txid)` to inbound DNS responses so unsolicited UDP/53 spoofs
 * cannot reach wire_meta_ring or poison DNS pinning (H-1). */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 32768);
	__type(key, struct warden_dns_req_key);
	__type(value, __u64);
} dns_pending_req SEC(".maps");

static __always_inline bool dns_hdr_extract(struct __sk_buff *skb, __u32 proto,
					    __u32 l4_off, __u16 *txid_be,
					    bool *is_response)
{
	__u32 dns_off = 0;
	if (proto == IPPROTO_UDP) {
		dns_off = l4_off + 8;
	} else if (proto == IPPROTO_TCP) {
		__u8 doff_byte = 0;
		if (bpf_skb_load_bytes(skb, l4_off + 12, &doff_byte, 1) < 0)
			return false;
		__u32 tcp_hdr_len = ((__u32)(doff_byte >> 4)) * 4;
		if (tcp_hdr_len < 20 || tcp_hdr_len > 60)
			return false;
		dns_off = l4_off + tcp_hdr_len + 2; /* skip 2B DNS-over-TCP length */
	} else {
		return false;
	}

	__u8 dns_hdr[4] = {};
	if (bpf_skb_load_bytes(skb, dns_off, dns_hdr, sizeof(dns_hdr)) < 0)
		return false;

	__builtin_memcpy(txid_be, dns_hdr, 2);
	*is_response = (dns_hdr[2] & 0x80U) != 0U;
	return true;
}

static __always_inline void wire_count(__u32 slot)
{
	if (slot >= WARDEN_WIRE_STATS)
		return;
	__u64 *n = bpf_map_lookup_elem(&wire_meta_stats, &slot);
	if (n)
		__sync_fetch_and_add(n, 1);
}

static __always_inline bool wire_tap_enabled(void)
{
	__u32 slot = CFG_WIRE_TAP_EMIT;
	__u32 *on = bpf_map_lookup_elem(&runtime_cfg, &slot);
	/* Fail CLOSED (disabled unless explicitly set to 1). */
	return on && *on == 1;
}

static __always_inline void sock_proc_record(struct bpf_sock_addr *ctx)
{
	__u64 cookie = bpf_get_socket_cookie(ctx);
	if (cookie == 0)
		return;

	__u64 id = bpf_get_current_pid_tgid();
	__u64 ug = bpf_get_current_uid_gid();
	__u64 now_ns = bpf_ktime_get_ns();
	__u64 cgid = bpf_get_current_cgroup_id();

	struct warden_sock_ctx *existing = bpf_map_lookup_elem(&sock_proc_map, &cookie);
	if (existing) {
		existing->pid = (__u32)(id >> 32);
		existing->uid = (__u32)ug;
		existing->cgroup_id = cgid;
		existing->last_seen_ns = now_ns;
		wire_count(WARDEN_WIRE_STAT_SOCK_UPD);
		return;
	}

	struct warden_sock_ctx val = {};
	val.pid = (__u32)(id >> 32);
	val.uid = (__u32)ug;
	val.cgroup_id = cgid;
	val.last_seen_ns = now_ns;
	val.flags = 0;
	bpf_map_update_elem(&sock_proc_map, &cookie, &val, BPF_ANY);
	wire_count(WARDEN_WIRE_STAT_SOCK_UPD);
}

static __always_inline void wire_tap_inspect_skb(struct __sk_buff *skb,
						 bool is_ingress,
						 __u32 family,
						 __u32 proto,
						 const __u8 *peer_addr,
						 __u16 sport_be,
						 __u16 dport_be,
						 __u32 l4_off)
{
	if (!wire_tap_enabled())
		return;
	if (proto != IPPROTO_TCP && proto != IPPROTO_UDP)
		return;

	__u32 l4_hdr_len = 8;
	if (proto == IPPROTO_TCP) {
		__u8 doff = 0;
		if (bpf_skb_load_bytes(skb, l4_off + 12, &doff, 1) < 0)
			return;
		l4_hdr_len = ((__u32)(doff >> 4) & 0x0fu) * 4u;
		if (l4_hdr_len < 20 || l4_hdr_len > 60)
			return;
	}

	__u32 l7_off = l4_off + l4_hdr_len;
	if (skb->len <= l7_off)
		return;
	__u32 avail = skb->len - l7_off;

	__u8 probe[6] = {};
	bool have_probe6 = false;
	if (avail >= 6) {
		if (bpf_skb_load_bytes(skb, l7_off, probe, 6) < 0)
			return;
		have_probe6 = true;
	} else if (avail >= 1) {
		/* WRD-18: Allow 1..5-byte TCP_NODELAY split TLS ClientHello prefix. */
		if (bpf_skb_load_bytes(skb, l7_off, probe, 1) < 0)
			return;
	} else {
		return;
	}

	__u64 cookie = bpf_get_socket_cookie(skb);
	struct warden_sock_ctx *sctx =
		cookie ? bpf_map_lookup_elem(&sock_proc_map, &cookie) : NULL;

	__u8 wire_kind = 0;
	bool is_dns = (sport_be == bpf_htons(53) || dport_be == bpf_htons(53));
	__u32 captured = avail > WARDEN_WIRE_MAX_PAYLOAD ? WARDEN_WIRE_MAX_PAYLOAD : avail;
	if (is_dns) {
		if (proto == IPPROTO_UDP && avail < 12)
			return;
		if (proto == IPPROTO_TCP && avail < 1)
			return;
		wire_kind = is_ingress ? WARDEN_WIRE_DNS_INGRESS : WARDEN_WIRE_DNS_EGRESS;
		wire_count(WARDEN_WIRE_STAT_DNS);
	} else if (!is_ingress && proto == IPPROTO_TCP && sctx &&
		   (sctx->flags & WARDEN_SOCK_TLS_SPLIT) &&
		   !(sctx->flags & WARDEN_SOCK_TLS_SENT)) {
		__u32 old_flags = __sync_fetch_and_or(&sctx->flags, 0u);
		__u32 segs = (old_flags >> WARDEN_SOCK_TLS_SEG_SHIFT) & WARDEN_SOCK_TLS_SEG_MASK;
		__u32 rem = (old_flags >> WARDEN_SOCK_TLS_REM_SHIFT) & WARDEN_SOCK_TLS_REM_MASK;
		if (segs < WARDEN_SOCK_TLS_SEG_MASK)
			segs += 1u;
		/* W8-HI-12: Exclude 5-byte TLS continuation record headers from remaining
		 * handshake payload byte count. */
		__u32 payload_bytes = captured;
		if (have_probe6 && probe[0] == 0x16 && probe[1] == 0x03 && captured > 5u)
			payload_bytes = captured - 5u;
		rem = (rem > payload_bytes) ? (rem - payload_bytes) : 0u;
		__u32 new_flags = (old_flags &
				   ~((WARDEN_SOCK_TLS_SEG_MASK << WARDEN_SOCK_TLS_SEG_SHIFT) |
				     (WARDEN_SOCK_TLS_REM_MASK << WARDEN_SOCK_TLS_REM_SHIFT))) |
				  ((segs & WARDEN_SOCK_TLS_SEG_MASK) << WARDEN_SOCK_TLS_SEG_SHIFT) |
				  ((rem & WARDEN_SOCK_TLS_REM_MASK) << WARDEN_SOCK_TLS_REM_SHIFT);
		if (rem == 0)
			new_flags |= WARDEN_SOCK_TLS_SENT;
		__sync_val_compare_and_swap(&sctx->flags, old_flags, new_flags);
		wire_kind = WARDEN_WIRE_TLS_HELLO;
		wire_count(WARDEN_WIRE_STAT_TLS);
	} else if (!is_ingress && proto == IPPROTO_TCP && have_probe6 &&
		   probe[0] == 0x16 && probe[5] == 0x01) {
		if (!sctx && cookie) {
			struct warden_sock_ctx lazy = {};
			lazy.cgroup_id = bpf_skb_cgroup_id(skb);
			bpf_map_update_elem(&sock_proc_map, &cookie, &lazy, BPF_NOEXIST);
			sctx = bpf_map_lookup_elem(&sock_proc_map, &cookie);
		}
		if (sctx) {
			if (sctx->flags & WARDEN_SOCK_TLS_SENT)
				return;
			__u32 rec_len = (((__u32)probe[3]) << 8) | (__u32)probe[4];
			__u32 want_total = 5u + rec_len;
			__u8 hs_len_buf[3] = {};
			bool have_hs_len = false;
			if (avail >= 9 && bpf_skb_load_bytes(skb, l7_off + 6, hs_len_buf, 3) == 0) {
				have_hs_len = true;
				__u32 hs_total = 9u +
					(((__u32)hs_len_buf[0] << 16) |
					 ((__u32)hs_len_buf[1] << 8) |
					 (__u32)hs_len_buf[2]);
				if (hs_total > want_total)
					want_total = hs_total;
			} else {
				want_total = 2048u;
			}
			if (want_total > 4096u)
				want_total = 4096u;
			if (have_hs_len && avail >= want_total && avail <= WARDEN_WIRE_MAX_PAYLOAD) {
				__sync_fetch_and_or(&sctx->flags, WARDEN_SOCK_TLS_SENT);
			} else {
				__u32 rem = (want_total > captured) ? (want_total - captured) : 0u;
				__u32 old_flags = __sync_fetch_and_or(&sctx->flags, 0u);
				__u32 new_flags = (old_flags &
						   ~((WARDEN_SOCK_TLS_SEG_MASK << WARDEN_SOCK_TLS_SEG_SHIFT) |
						     (WARDEN_SOCK_TLS_REM_MASK << WARDEN_SOCK_TLS_REM_SHIFT))) |
						  WARDEN_SOCK_TLS_SPLIT |
						  (1u << WARDEN_SOCK_TLS_SEG_SHIFT) |
						  ((rem & WARDEN_SOCK_TLS_REM_MASK) << WARDEN_SOCK_TLS_REM_SHIFT);
				__sync_val_compare_and_swap(&sctx->flags, old_flags, new_flags);
			}
		}
		wire_kind = WARDEN_WIRE_TLS_HELLO;
		wire_count(WARDEN_WIRE_STAT_TLS);
	} else if (!is_ingress && proto == IPPROTO_TCP && !have_probe6 &&
		   probe[0] == 0x16) {
		if (!sctx && cookie) {
			struct warden_sock_ctx lazy = {};
			lazy.cgroup_id = bpf_skb_cgroup_id(skb);
			bpf_map_update_elem(&sock_proc_map, &cookie, &lazy, BPF_NOEXIST);
			sctx = bpf_map_lookup_elem(&sock_proc_map, &cookie);
		}
		if (sctx) {
			if (sctx->flags & (WARDEN_SOCK_TLS_SENT | WARDEN_SOCK_TLS_SPLIT))
				return;
			__u32 rem = 2048u > captured ? (2048u - captured) : 0u;
			__u32 old_flags = __sync_fetch_and_or(&sctx->flags, 0u);
			__u32 new_flags = (old_flags &
					   ~((WARDEN_SOCK_TLS_SEG_MASK << WARDEN_SOCK_TLS_SEG_SHIFT) |
					     (WARDEN_SOCK_TLS_REM_MASK << WARDEN_SOCK_TLS_REM_SHIFT))) |
					  WARDEN_SOCK_TLS_SPLIT |
					  (1u << WARDEN_SOCK_TLS_SEG_SHIFT) |
					  ((rem & WARDEN_SOCK_TLS_REM_MASK) << WARDEN_SOCK_TLS_REM_SHIFT);
			__sync_val_compare_and_swap(&sctx->flags, old_flags, new_flags);
		}
		wire_kind = WARDEN_WIRE_TLS_HELLO;
		wire_count(WARDEN_WIRE_STAT_TLS);
	} else if (!is_ingress && proto == IPPROTO_UDP && avail >= 20 &&
		   (probe[0] & 0x80u) != 0 &&
		   (probe[1] || probe[2] || probe[3] || probe[4])) {
		__u32 qver = (((__u32)probe[1]) << 24) | (((__u32)probe[2]) << 16) |
			     (((__u32)probe[3]) << 8) | (__u32)probe[4];
		__u8 qtype = (probe[0] & 0x30u) >> 4;
		bool is_quic_v1_init = (qver != 0x6b3343cfu && qtype == 0u);
		bool is_quic_v2_init = (qver == 0x6b3343cfu && qtype == 1u);
		if (!is_quic_v1_init && !is_quic_v2_init)
			return;
		__u64 dcid_h = 0;
		bpf_skb_load_bytes(skb, l7_off + 6, &dcid_h, sizeof(dcid_h));
		struct warden_quic_dedup_key qk = { .cookie = cookie, .dcid_hash = dcid_h };
		if (bpf_map_lookup_elem(&quic_dcid_dedup, &qk))
			return;
		__u8 seen = 1;
		bpf_map_update_elem(&quic_dcid_dedup, &qk, &seen, BPF_ANY);
		wire_kind = WARDEN_WIRE_QUIC_INITIAL;
		wire_count(WARDEN_WIRE_STAT_QUIC);
	} else {
		return;
	}

	struct warden_wire_meta *m = bpf_ringbuf_reserve(&wire_meta_ring, sizeof(*m), 0);
	if (!m) {
		wire_count(WARDEN_WIRE_STAT_DROP);
		return;
	}

	/* Clear the fixed 64-byte header. The payload is fully written by the
	 * bounded copy below, and userspace reads only `payload_len` bytes
	 * (`WireMetaRecord::decode` slices 64..64+payload_len); ringbuf data pages
	 * are allocated with __GFP_ZERO, so the tail of the reservation cannot
	 * disclose kernel memory. Do not unroll a full 1088-byte clear here: every
	 * additional store is multiplied by the egress program's verifier state
	 * count and pushes Linux 5.15 past its 1M processed-instruction budget. */
	__builtin_memset(m, 0, 64);
	m->socket_cookie = cookie;
	m->cgroup_id = sctx ? sctx->cgroup_id : bpf_skb_cgroup_id(skb);
	m->ts_ns = bpf_ktime_get_ns();
	m->pid = sctx ? sctx->pid : 0;
	m->uid = sctx ? sctx->uid : 0;
	m->family = (__u16)family;
	m->proto = (__u8)proto;
	m->wire_kind = wire_kind;
	m->sport = sport_be;
	m->dport = dport_be;
	__builtin_memcpy(m->peer_addr, peer_addr, 16);

	/* Clamp in place (not into a `min()` temporary) behind an optimization
	 * barrier: clang otherwise folds this test into the unrelated
	 * `avail > MAX` truncation test and hands the *unclamped* spilled `avail`
	 * slot to the helper as ARG_CONST_SIZE, which the 5.15 verifier sees as
	 * umax=U32_MAX and rejects ("invalid access to memory, mem_size=1088
	 * off=64 size=0"). The barriered value is the one the verifier refines. */
	__u32 copy_len = avail;
	asm volatile("" : "+r"(copy_len));
	if (copy_len > WARDEN_WIRE_MAX_PAYLOAD)
		copy_len = WARDEN_WIRE_MAX_PAYLOAD;
	/* Force the verifier-visible range to 1..MAX with exact ALU operations.
	 * A `copy_len < 1` test is compiled to `JNE 0`, which refines only the
	 * tnum, so umin_value stays 0 and 5.15 rejects ARG_CONST_SIZE with
	 * "invalid access to memory, mem_size=1088 off=64 size=0". `&= MAX-1`
	 * (1024 is a power of two) and `+ 1` are modelled exactly: umin=1,
	 * umax=1024. A zero `copy_len` (avail == 0) becomes 1024; the helper
	 * load then fails and the record is discarded exactly as before. */
	copy_len = ((copy_len - 1u) & (WARDEN_WIRE_MAX_PAYLOAD - 1u)) + 1u;
	asm volatile("" : "+r"(copy_len));
	/* V9-H02: Record true L7 wire length and truncation bit so userspace can
	 * detect and emit telemetry if an oversized DNS/TLS payload was truncated. */
	m->wire_len = avail > 0xFFFFu ? 0xFFFFu : (__u16)avail;
	if (avail > WARDEN_WIRE_MAX_PAYLOAD)
		m->flags |= WARDEN_WIRE_FLAG_TRUNCATED;
	/* One bounded copy: the destination is the constant `&m->payload[0]` and
	 * `copy_len` is clamped to 1..1024 above, so the 5.15/6.1 verifier sees a
	 * constant pointer plus a bounded size (not a variable-offset pointer).
	 * Earlier chunked copies made the egress program's verifier state explode
	 * past the 1M processed-instruction budget on 5.15. The empty asm is a
	 * compiler barrier: it pins the clamped value in a register so clang cannot
	 * substitute the original unclamped `avail` at the call site. */
	asm volatile("" : "+r"(copy_len));
	if (bpf_skb_load_bytes(skb, l7_off, &m->payload[0], copy_len) < 0) {
		bpf_ringbuf_discard(m, 0);
		wire_count(WARDEN_WIRE_STAT_DROP);
		return;
	}
	m->payload_len = (__u16)copy_len;

	wire_count(WARDEN_WIRE_STAT_SUBMIT);
	bpf_ringbuf_submit(m, 0);
}

/* A plain ARRAY, not PERCPU: a DENY match is rare, and userspace must be able
 * to record a failed rule insert (WARDEN_EGRESS_MAP_FULL) into the same set of
 * counters the reader samples. __sync_fetch_and_add keeps the shared u64 exact
 * even when several CPUs match the same rule in the same instant. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, WARDEN_EGRESS_STATS);
	__type(key, __u32);
	__type(value, __u64);
} egress_stats SEC(".maps");

static __always_inline void egress_count(__u32 stat)
{
	__u64 *n = bpf_map_lookup_elem(&egress_stats, &stat);
	if (n)
		__sync_fetch_and_add(n, 1);
}

static __always_inline bool lpm_rule_matches(const struct warden_lpm_rule *r,
					     __u32 protocol, __u16 port_be,
					     __u64 now_ns)
{
	if (!r)
		return false;
	if (r->expires_ns != 0 && now_ns >= r->expires_ns)
		return false;
	/* W8-H04: Obscured-header wildcard matching (protocol == 0 or port_be == 0)
	 * applies strictly to DENY rules (r->deny != 0), never to scoped ALLOW carve-outs. */
	if (r->proto != 0) {
		if (protocol == 0) {
			if (r->deny == 0)
				return false;
		} else if ((__u32)r->proto != protocol) {
			return false;
		}
	}
	if (r->port != 0) {
		if (port_be == 0) {
			if (r->deny == 0)
				return false;
		} else if (r->port != port_be) {
			return false;
		}
	}
	return true;
}

#define WARDEN_IPPROTO_MPTCP 262u

static __always_inline bool egress_containment_armed(void)
{
	__u32 slot = CFG_CONTAINMENT_ARM;
	__u32 *v = bpf_map_lookup_elem(&runtime_cfg, &slot);
	return v && *v == 1;
}

static __always_inline bool addr_is_loopback(__u32 family, const void *addr)
{
	const __u8 *b = (const __u8 *)addr;
	if (family == AF_INET)
		return b[0] == 127;
	if (family == AF_INET6) {
		return b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 &&
		       b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
		       b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0 &&
		       b[12] == 0 && b[13] == 0 && b[14] == 0 && b[15] == 1;
	}
	return false;
}

static __always_inline __u32 lpm_opaque32(__u32 x)
{
	asm volatile("" : "+r"(x));
	return x;
}

static __always_inline __u64 lpm_opaque64(__u64 x)
{
	asm volatile("" : "+r"(x));
	return x;
}

static __always_inline __u32 lpm_nz32(__u32 x)
{
	__u32 v = lpm_opaque32(x);
	__u32 neg = lpm_opaque32(0u - v);
	return lpm_opaque32((v | neg) >> 31);
}

static __always_inline __u32 lpm_eq32(__u32 a, __u32 b)
{
	return lpm_opaque32(lpm_nz32(a ^ b)) ^ 1u;
}

static __always_inline __u32 lpm_eq64(__u64 a, __u64 b)
{
	__u64 x = lpm_opaque64(a ^ b);
	__u64 neg = lpm_opaque64(0ULL - x);
	return lpm_opaque32((__u32)(((x | neg) >> 63) ^ 1ULL));
}

static __always_inline __u32 lpm_lt64(__u64 a, __u64 b)
{
	__u64 d = lpm_opaque64(a - b);
	__u64 aa = lpm_opaque64(a);
	__u64 bb = lpm_opaque64(b);
	__u64 borrow = (~aa & bb) | (~(aa ^ bb) & d);
	return lpm_opaque32((__u32)(borrow >> 63));
}

static __always_inline __u32 lpm_match_flag_nc(const struct warden_lpm_rule *r,
						__u32 protocol, __u16 port_be,
						__u64 now_ns)
{
	__u32 deny_nz = lpm_nz32(r->deny);
	__u32 not_expired = lpm_eq64(r->expires_ns, 0ULL) |
			    lpm_lt64(now_ns, r->expires_ns);
	__u32 proto_ok = lpm_eq32((__u32)r->proto, 0) |
			 (lpm_eq32(protocol, 0) & deny_nz) |
			 (lpm_nz32(protocol) & lpm_eq32((__u32)r->proto, protocol));
	__u32 port_ok = lpm_eq32((__u32)r->port, 0) |
			(lpm_eq32((__u32)port_be, 0) & deny_nz) |
			(lpm_nz32((__u32)port_be) &
			 lpm_eq32((__u32)r->port, (__u32)port_be));
	return lpm_opaque32(not_expired & proto_ok & port_ok);
}

static __always_inline __u32 lpm_hi_mask32(__u32 n)
{
	__u32 nn = lpm_opaque32(n);
	__u32 sh = lpm_opaque32(32u - nn) & 63u;
	return (__u32)(lpm_opaque64(0xffffffffULL) << sh);
}

static __always_inline __u32 lpm_word_bits(__u32 p, __u32 base)
{
	__s32 d = (__s32)lpm_opaque32(p - base);
	__u32 du = (__u32)d;
	__u32 sign = lpm_opaque32((__u32)(d >> 31));
	__u32 q = du & ~sign;
	__s32 e = (__s32)lpm_opaque32(q - 32u);
	__u32 eu = (__u32)e;
	__u32 sign2 = lpm_opaque32((__u32)(e >> 31));
	__u32 over = eu & ~sign2;
	return lpm_opaque32((__u32)(q - over));
}

static __always_inline void
egress_cov_addr_v4_bl(__u8 *addr, __u32 pfx)
{
	__be32 a;
	__builtin_memcpy(&a, addr, 4);
	__u32 mask = lpm_hi_mask32(pfx);
	__u32 host = bpf_ntohl(a) & mask;
	a = bpf_htonl(host);
	__builtin_memcpy(addr, &a, 4);
}

static __always_inline void
egress_cov_addr_v6_bl(__u8 *addr, __u32 pfx)
{
	__be32 words[4];
	__builtin_memcpy(words, addr, 16);
#pragma unroll
	for (int i = 0; i < 4; i++) {
		__u32 base = (__u32)(i * 32);
		__u32 q = lpm_word_bits(pfx, base);
		__u32 mask = lpm_hi_mask32(q);
		__u32 host = bpf_ntohl(words[i]) & mask;
		words[i] = bpf_htonl(host);
	}
	__builtin_memcpy(addr, words, 16);
}

struct lpm_walk_ctx_v4 {
	struct warden_lpm_v4_key base;
	__u32 protocol;
	__u16 port_be;
	__u64 now_ns;
	struct warden_lpm_rule *leaf_allow;
	struct warden_lpm_rule *deny;
	struct warden_lpm_rule *allow;
};

struct lpm_walk_ctx_v6 {
	struct warden_lpm_v6_key base;
	__u32 protocol;
	__u16 port_be;
	__u64 now_ns;
	struct warden_lpm_rule *leaf_allow;
	struct warden_lpm_rule *deny;
	struct warden_lpm_rule *allow;
};

static __attribute__((noinline)) long
lpm_cov_walk_v4_cb(__u32 idx, void *ctx)
{
	struct lpm_walk_ctx_v4 *x = ctx;
	if (idx >= 32u)
		return 1;
	__u32 p = 31u - idx;
	struct warden_lpm_v4_key k = x->base;
	egress_cov_addr_v4_bl(k.data.addr, p);
	k.prefixlen = 64u + p;
	struct warden_lpm_rule *rcov = bpf_map_lookup_elem(&egress_cov_v4, &k);
	if (!rcov)
		return 0;
	if (!lpm_match_flag_nc(rcov, x->protocol, x->port_be, x->now_ns))
		return 0;
	if (rcov->deny != 0) {
		x->deny = rcov;
		return 1;
	}
	if (!x->allow)
		x->allow = rcov;
	return 0;
}

static __attribute__((noinline)) long
lpm_cov_walk_v6_cb(__u32 idx, void *ctx)
{
	struct lpm_walk_ctx_v6 *x = ctx;
	if (idx >= 128u)
		return 1;
	struct warden_lpm_v6_key k = x->base;
	__u32 n = 31u - (idx & 31u);
	__u32 mask = lpm_hi_mask32(n);
	__be32 words[4];
	__builtin_memcpy(words, k.data.addr, 16);
	if (idx < 32u) {
		words[3] = bpf_htonl(bpf_ntohl(words[3]) & mask);
	} else if (idx < 64u) {
		words[2] = bpf_htonl(bpf_ntohl(words[2]) & mask);
		words[3] = 0;
	} else if (idx < 96u) {
		words[1] = bpf_htonl(bpf_ntohl(words[1]) & mask);
		words[2] = 0;
		words[3] = 0;
	} else {
		words[0] = bpf_htonl(bpf_ntohl(words[0]) & mask);
		words[1] = 0;
		words[2] = 0;
		words[3] = 0;
	}
	__builtin_memcpy(k.data.addr, words, 16);
	k.prefixlen = 191u - idx;
	struct warden_lpm_rule *rcov = bpf_map_lookup_elem(&egress_cov_v6, &k);
	if (!rcov)
		return 0;
	if (!lpm_match_flag_nc(rcov, x->protocol, x->port_be, x->now_ns))
		return 0;
	if (rcov->deny != 0) {
		x->deny = rcov;
		return 1;
	}
	if (!x->allow)
		x->allow = rcov;
	return 0;
}

static __attribute__((noinline)) struct warden_lpm_rule *
egress_lpm_probe_v4(__u64 cgid, const void *addr4, __u32 protocol,
		    __u16 port_be, __u64 now_ns)
{
	struct warden_lpm_v4_key k = {};
	k.prefixlen = 96;
	__be64 cgid_be = bpf_cpu_to_be64(cgid);
	__builtin_memcpy(k.data.cgroup_be, &cgid_be, 8);
	__builtin_memcpy(k.data.addr, addr4, 4);
	struct warden_lpm_rule *r = bpf_map_lookup_elem(&egress_lpm_v4, &k);
	struct lpm_walk_ctx_v4 x = {};
	x.base = k;
	x.protocol = protocol;
	x.port_be = port_be;
	x.now_ns = now_ns;
	if (lpm_rule_matches(r, protocol, port_be, now_ns)) {
		if (r->deny != 0)
			return r;
		x.leaf_allow = r;
	}
	bpf_loop(32, lpm_cov_walk_v4_cb, &x, 0);
	if (x.deny)
		return x.deny;
	if (x.leaf_allow)
		return x.leaf_allow;
	return x.allow;
}

static __attribute__((noinline)) struct warden_lpm_rule *
egress_lpm_probe_v6(__u64 cgid, const void *addr6, __u32 protocol,
		    __u16 port_be, __u64 now_ns)
{
	struct warden_lpm_v6_key k = {};
	k.prefixlen = 192;
	__be64 cgid_be = bpf_cpu_to_be64(cgid);
	__builtin_memcpy(k.data.cgroup_be, &cgid_be, 8);
	__builtin_memcpy(k.data.addr, addr6, 16);
	struct warden_lpm_rule *r = bpf_map_lookup_elem(&egress_lpm_v6, &k);
	struct lpm_walk_ctx_v6 x = {};
	x.base = k;
	x.protocol = protocol;
	x.port_be = port_be;
	x.now_ns = now_ns;
	if (lpm_rule_matches(r, protocol, port_be, now_ns)) {
		if (r->deny != 0)
			return r;
		x.leaf_allow = r;
	}
	bpf_loop(128, lpm_cov_walk_v6_cb, &x, 0);
	if (x.deny)
		return x.deny;
	if (x.leaf_allow)
		return x.leaf_allow;
	return x.allow;
}

struct lpm_ext_ctx_v4 {
	struct warden_lpm_v4_key base;
	__u64 now_ns;
	__u32 found;
	__u32 pfx;
};

struct lpm_ext_ctx_v6 {
	struct warden_lpm_v6_key base;
	__u64 now_ns;
	__u32 found;
	__u32 pfx;
};

static __attribute__((noinline)) long
lpm_ext_walk_v4_cb(__u32 idx, void *ctx)
{
	struct lpm_ext_ctx_v4 *x = ctx;
	if (idx >= 32u)
		return 1;
	__u32 p = 31u - idx;
	struct warden_lpm_v4_key k = x->base;
	egress_cov_addr_v4_bl(k.data.addr, p);
	k.prefixlen = 64u + p;
	struct warden_lpm_rule *r = bpf_map_lookup_elem(&egress_cov_v4, &k);
	if (!r || r->deny == 0)
		return 0;
	if (r->expires_ns != 0 && x->now_ns >= r->expires_ns)
		return 0;
	x->found = 1u;
	x->pfx = p;
	return 1;
}

static __attribute__((noinline)) long
lpm_ext_walk_v6_cb(__u32 idx, void *ctx)
{
	struct lpm_ext_ctx_v6 *x = ctx;
	if (idx >= 128u)
		return 1;
	struct warden_lpm_v6_key k = x->base;
	__u32 n = 31u - (idx & 31u);
	__u32 mask = lpm_hi_mask32(n);
	__be32 words[4];
	__builtin_memcpy(words, k.data.addr, 16);
	if (idx < 32u) {
		words[3] = bpf_htonl(bpf_ntohl(words[3]) & mask);
	} else if (idx < 64u) {
		words[2] = bpf_htonl(bpf_ntohl(words[2]) & mask);
		words[3] = 0;
	} else if (idx < 96u) {
		words[1] = bpf_htonl(bpf_ntohl(words[1]) & mask);
		words[2] = 0;
		words[3] = 0;
	} else {
		words[0] = bpf_htonl(bpf_ntohl(words[0]) & mask);
		words[1] = 0;
		words[2] = 0;
		words[3] = 0;
	}
	__builtin_memcpy(k.data.addr, words, 16);
	k.prefixlen = 191u - idx;
	struct warden_lpm_rule *r = bpf_map_lookup_elem(&egress_cov_v6, &k);
	if (!r || r->deny == 0)
		return 0;
	if (r->expires_ns != 0 && x->now_ns >= r->expires_ns)
		return 0;
	x->found = 1u;
	x->pfx = 127u - idx;
	return 1;
}

static __attribute__((noinline)) struct warden_lpm_rule *
egress_lpm_wildcard_deny_v4(__u64 cgid, const void *addr4, __u64 now_ns)
{
	struct warden_lpm_v4_key k = {};
	k.prefixlen = 96;
	__be64 cgid_be = bpf_cpu_to_be64(cgid);
	__builtin_memcpy(k.data.cgroup_be, &cgid_be, 8);
	__builtin_memcpy(k.data.addr, addr4, 4);
	struct warden_lpm_rule *r = bpf_map_lookup_elem(&egress_lpm_v4, &k);
	if (r && r->deny != 0 &&
	    (r->expires_ns == 0 || now_ns < r->expires_ns))
		return r;
	struct lpm_ext_ctx_v4 x = {};
	x.base = k;
	x.now_ns = now_ns;
	bpf_loop(32, lpm_ext_walk_v4_cb, &x, 0);
	if (!x.found)
		return NULL;
	struct warden_lpm_v4_key wk = {};
	wk.prefixlen = 64u + x.pfx;
	__builtin_memcpy(wk.data.cgroup_be, k.data.cgroup_be, 8);
	__builtin_memcpy(wk.data.addr, addr4, 4);
	egress_cov_addr_v4_bl(wk.data.addr, x.pfx);
	r = bpf_map_lookup_elem(&egress_cov_v4, &wk);
	if (r && r->deny != 0)
		return r;
	return NULL;
}

static __attribute__((noinline)) struct warden_lpm_rule *
egress_lpm_wildcard_deny_v6(__u64 cgid, const void *addr6, __u64 now_ns)
{
	struct warden_lpm_v6_key k = {};
	k.prefixlen = 192;
	__be64 cgid_be = bpf_cpu_to_be64(cgid);
	__builtin_memcpy(k.data.cgroup_be, &cgid_be, 8);
	__builtin_memcpy(k.data.addr, addr6, 16);
	struct warden_lpm_rule *r = bpf_map_lookup_elem(&egress_lpm_v6, &k);
	if (r && r->deny != 0 &&
	    (r->expires_ns == 0 || now_ns < r->expires_ns))
		return r;
	struct lpm_ext_ctx_v6 x = {};
	x.base = k;
	x.now_ns = now_ns;
	bpf_loop(128, lpm_ext_walk_v6_cb, &x, 0);
	if (!x.found)
		return NULL;
	struct warden_lpm_v6_key wk = {};
	wk.prefixlen = 64u + x.pfx;
	__builtin_memcpy(wk.data.cgroup_be, k.data.cgroup_be, 8);
	__builtin_memcpy(wk.data.addr, addr6, 16);
	egress_cov_addr_v6_bl(wk.data.addr, x.pfx);
	r = bpf_map_lookup_elem(&egress_cov_v6, &wk);
	if (r && r->deny != 0)
		return r;
	return NULL;
}

/* R42-T1-01: both prefix walks keep ALLOW as a fallback and only
 * short-circuit on a matching DENY, so covering-prefix DENY wins over
 * narrower ALLOW rules (and expired/port-mismatched entries never shadow). */
/* RASA-086: Check leaf cgroup, bounded ancestor hierarchy (deepest child to
 * top slice via level 7..1), and finally wildcard cgid=0. Split between
 * task-context (`cgroup/sock_addr`) and skb-context (`cgroup_skb/egress`) so
 * the BPF verifier never sees disallowed helper references across prog types. */
struct lpm_cgroup_ctx_v4 {
	__u8 addr[16];
	__u32 protocol;
	__u16 port_be;
	__u64 now_ns;
	__u64 cgid;
	struct warden_lpm_rule *best_allow;
	struct warden_lpm_rule *deny;
};

struct lpm_cgroup_ctx_v6 {
	__u8 addr[16];
	__u32 protocol;
	__u16 port_be;
	__u64 now_ns;
	__u64 cgid;
	struct warden_lpm_rule *best_allow;
	struct warden_lpm_rule *deny;
};

static __attribute__((noinline)) long
lpm_cgroup_walk_v4_cb(__u32 idx, void *ctx)
{
	struct lpm_cgroup_ctx_v4 *x = ctx;
	if (idx >= 9u)
		return 1;
	__u64 id;
	if (idx == 0)
		id = x->cgid;
	else if (idx == 8)
		id = 0;
	else
		id = bpf_get_current_ancestor_cgroup_id(8u - idx);
	if (idx == 0 && id == 0)
		return 0;
	if (idx != 0 && idx != 8 &&
	    (x->cgid == 0 || id == 0 || id == x->cgid))
		return 0;
	__u8 addr4[4] = {};
	__builtin_memcpy(addr4, x->addr, 4);
	struct warden_lpm_rule *r =
		egress_lpm_probe_v4(id, addr4, x->protocol, x->port_be, x->now_ns);
	if (r) {
		if (r->deny) {
			x->deny = r;
			return 1;
		}
		if (!x->best_allow)
			x->best_allow = r;
	}
	return 0;
}

static __attribute__((noinline)) long
lpm_cgroup_walk_v6_cb(__u32 idx, void *ctx)
{
	struct lpm_cgroup_ctx_v6 *x = ctx;
	if (idx >= 9u)
		return 1;
	__u64 id;
	if (idx == 0)
		id = x->cgid;
	else if (idx == 8)
		id = 0;
	else
		id = bpf_get_current_ancestor_cgroup_id(8u - idx);
	if (idx == 0 && id == 0)
		return 0;
	if (idx != 0 && idx != 8 &&
	    (x->cgid == 0 || id == 0 || id == x->cgid))
		return 0;
	__u8 addr6[16] = {};
	__builtin_memcpy(addr6, x->addr, 16);
	struct warden_lpm_rule *r =
		egress_lpm_probe_v6(id, addr6, x->protocol, x->port_be, x->now_ns);
	if (r) {
		if (r->deny) {
			x->deny = r;
			return 1;
		}
		if (!x->best_allow)
			x->best_allow = r;
	}
	return 0;
}

static __always_inline struct warden_lpm_rule *
egress_lpm_lookup_v4(__u64 cgid, const void *addr4, __u32 protocol,
		     __u16 port_be, __u64 now_ns)
{
	struct lpm_cgroup_ctx_v4 x = {};
	__builtin_memcpy(x.addr, addr4, 4);
	x.protocol = protocol;
	x.port_be = port_be;
	x.now_ns = now_ns;
	x.cgid = cgid;
	bpf_loop(9, lpm_cgroup_walk_v4_cb, &x, 0);
	if (x.deny)
		return x.deny;
	return x.best_allow;
}

static __always_inline struct warden_lpm_rule *
egress_lpm_lookup_v6(__u64 cgid, const void *addr6, __u32 protocol,
		     __u16 port_be, __u64 now_ns)
{
	struct lpm_cgroup_ctx_v6 x = {};
	__builtin_memcpy(x.addr, addr6, 16);
	x.protocol = protocol;
	x.port_be = port_be;
	x.now_ns = now_ns;
	x.cgid = cgid;
	bpf_loop(9, lpm_cgroup_walk_v6_cb, &x, 0);
	if (x.deny)
		return x.deny;
	return x.best_allow;
}

struct lpm_skb_ctx_v4 {
	struct __sk_buff *skb;
	__u8 addr4[4];
	__u32 protocol;
	__u16 port_be;
	__u32 ext_overflow;
	__u64 now_ns;
	__u64 cgid;
	struct warden_lpm_rule *best_allow;
	struct warden_lpm_rule *deny;
};

struct lpm_skb_ctx_v6 {
	struct __sk_buff *skb;
	__u8 addr6[16];
	__u32 protocol;
	__u16 port_be;
	__u32 ext_overflow;
	__u64 now_ns;
	__u64 cgid;
	struct warden_lpm_rule *best_allow;
	struct warden_lpm_rule *deny;
};

static __attribute__((noinline)) long
lpm_skb_walk_v4_cb(__u32 idx, void *ctx);
static __attribute__((noinline)) long
lpm_skb_ext_v4_cb(__u32 idx, void *ctx);

static __always_inline struct warden_lpm_rule *
egress_skb_lpm_lookup_v4(struct __sk_buff *skb, const void *addr4,
			 __u64 proto_port, __u64 now_ns, __u32 ext_overflow)
{
	__u64 cgid = bpf_skb_cgroup_id(skb);
	struct warden_lpm_rule *best_allow = NULL;
	struct lpm_skb_ctx_v4 x = {};
	x.skb = skb;
	__builtin_memcpy(x.addr4, addr4, 4);
	x.protocol = (__u32)(proto_port >> 16);
	x.port_be = (__u16)(proto_port & 0xFFFFu);
	x.ext_overflow = ext_overflow;
	x.now_ns = now_ns;
	x.cgid = cgid;
	bpf_loop(9, lpm_skb_walk_v4_cb, &x, 0);
	if (!x.deny && ext_overflow)
		bpf_loop(9, lpm_skb_ext_v4_cb, &x, 0);
	best_allow = x.best_allow;
	if (x.deny)
		return x.deny;
	return best_allow;
}

static __attribute__((noinline)) long
lpm_skb_walk_v4_cb(__u32 idx, void *ctx)
{
	struct lpm_skb_ctx_v4 *x = ctx;
	if (idx >= 9u)
		return 1;
	__u64 anc;
	if (idx == 0) {
		anc = x->cgid;
	} else if (idx == 8) {
		anc = 0;
	} else {
		__u32 lvl = 8u - idx;
		struct __sk_buff *skb = x->skb;
		anc = bpf_skb_ancestor_cgroup_id(skb, lvl);
	}
	if (idx == 0 && anc == 0)
		return 0;
	if (idx != 0 && idx != 8 &&
	    (x->cgid == 0 || anc == 0 || anc == x->cgid))
		return 0;
	__u8 addr4[4] = {};
	__builtin_memcpy(addr4, x->addr4, 4);
	__u32 protocol = x->protocol;
	__u16 port_be = x->port_be;
	__u64 now_ns = x->now_ns;
	struct warden_lpm_rule *r =
		egress_lpm_probe_v4(anc, addr4, protocol, port_be, now_ns);
	if (r) {
		if (r->deny != 0) {
			x->deny = r;
			return 1;
		}
		if (!x->best_allow)
			x->best_allow = r;
	}
	return 0;
}

static __attribute__((noinline)) long
lpm_skb_ext_v4_cb(__u32 idx, void *ctx)
{
	struct lpm_skb_ctx_v4 *x = ctx;
	if (idx >= 9u)
		return 1;
	__u64 anc;
	if (idx == 0) {
		anc = x->cgid;
	} else if (idx == 8) {
		anc = 0;
	} else {
		__u32 lvl = 8u - idx;
		struct __sk_buff *skb = x->skb;
		anc = bpf_skb_ancestor_cgroup_id(skb, lvl);
	}
	if (idx == 0 && anc == 0)
		return 0;
	if (idx != 0 && idx != 8 &&
	    (x->cgid == 0 || anc == 0 || anc == x->cgid))
		return 0;
	__u8 addr4[4] = {};
	__builtin_memcpy(addr4, x->addr4, 4);
	__u64 now_ns = x->now_ns;
	struct warden_lpm_rule *r =
		egress_lpm_wildcard_deny_v4(anc, addr4, now_ns);
	if (r) {
		x->deny = r;
		return 1;
	}
	return 0;
}

static __attribute__((noinline)) long
lpm_skb_walk_v6_cb(__u32 idx, void *ctx);
static __attribute__((noinline)) long
lpm_skb_ext_v6_cb(__u32 idx, void *ctx);

static __always_inline struct warden_lpm_rule *
egress_skb_lpm_lookup_v6(struct __sk_buff *skb, const void *addr6,
			 __u64 proto_port, __u64 now_ns, __u32 ext_overflow)
{
	__u64 cgid = bpf_skb_cgroup_id(skb);
	struct warden_lpm_rule *best_allow = NULL;
	struct lpm_skb_ctx_v6 x = {};
	x.skb = skb;
	__builtin_memcpy(x.addr6, addr6, 16);
	x.protocol = (__u32)(proto_port >> 16);
	x.port_be = (__u16)(proto_port & 0xFFFFu);
	x.ext_overflow = ext_overflow;
	x.now_ns = now_ns;
	x.cgid = cgid;
	bpf_loop(9, lpm_skb_walk_v6_cb, &x, 0);
	if (!x.deny && ext_overflow)
		bpf_loop(9, lpm_skb_ext_v6_cb, &x, 0);
	best_allow = x.best_allow;
	if (x.deny)
		return x.deny;
	return best_allow;
}

static __attribute__((noinline)) long
lpm_skb_walk_v6_cb(__u32 idx, void *ctx)
{
	struct lpm_skb_ctx_v6 *x = ctx;
	if (idx >= 9u)
		return 1;
	__u64 anc;
	if (idx == 0) {
		anc = x->cgid;
	} else if (idx == 8) {
		anc = 0;
	} else {
		__u32 lvl = 8u - idx;
		struct __sk_buff *skb = x->skb;
		anc = bpf_skb_ancestor_cgroup_id(skb, lvl);
	}
	if (idx == 0 && anc == 0)
		return 0;
	if (idx != 0 && idx != 8 &&
	    (x->cgid == 0 || anc == 0 || anc == x->cgid))
		return 0;
	__u8 addr6[16] = {};
	__builtin_memcpy(addr6, x->addr6, 16);
	__u32 protocol = x->protocol;
	__u16 port_be = x->port_be;
	__u64 now_ns = x->now_ns;
	struct warden_lpm_rule *r =
		egress_lpm_probe_v6(anc, addr6, protocol, port_be, now_ns);
	if (r) {
		if (r->deny != 0) {
			x->deny = r;
			return 1;
		}
		if (!x->best_allow)
			x->best_allow = r;
	}
	return 0;
}

static __attribute__((noinline)) long
lpm_skb_ext_v6_cb(__u32 idx, void *ctx)
{
	struct lpm_skb_ctx_v6 *x = ctx;
	if (idx >= 9u)
		return 1;
	__u64 anc;
	if (idx == 0) {
		anc = x->cgid;
	} else if (idx == 8) {
		anc = 0;
	} else {
		__u32 lvl = 8u - idx;
		struct __sk_buff *skb = x->skb;
		anc = bpf_skb_ancestor_cgroup_id(skb, lvl);
	}
	if (idx == 0 && anc == 0)
		return 0;
	if (idx != 0 && idx != 8 &&
	    (x->cgid == 0 || anc == 0 || anc == x->cgid))
		return 0;
	__u8 addr6[16] = {};
	__builtin_memcpy(addr6, x->addr6, 16);
	__u64 now_ns = x->now_ns;
	struct warden_lpm_rule *r =
		egress_lpm_wildcard_deny_v6(anc, addr6, now_ns);
	if (r) {
		x->deny = r;
		return 1;
	}
	return 0;
}

static __always_inline int egress_apply_deny_gate(bool for_packet)
{
	__u32 arm_slot = CFG_EGRESS_ARM;
	__u32 *armed = bpf_map_lookup_elem(&runtime_cfg, &arm_slot);
	if (!(armed && *armed == 1)) {
		egress_count(for_packet ? WARDEN_EGRESS_PKT_SHADOW : WARDEN_EGRESS_HIT_DENY);
		return 1;
	}
	if (for_packet) {
		__u32 pkt_slot = CFG_EGRESS_PKT_ARM;
		__u32 *pkt_armed = bpf_map_lookup_elem(&runtime_cfg, &pkt_slot);
		if (!(pkt_armed && *pkt_armed == 1)) {
			egress_count(WARDEN_EGRESS_PKT_SHADOW);
			return 1;
		}
		egress_count(WARDEN_EGRESS_PKT_DENIED);
		return 0;
	}
	egress_count(WARDEN_EGRESS_DENIED);
	return 0;
}

/* The single decision routine shared by TCP connect and UDP sendmsg, v4+v6.
 * `addr` points to 4 or 16 already-network-order bytes on the BPF stack.
 * Precedence:
 *   1. Exact tuple in `egress_policy` (specific port, then port == 0).
 *   2. LPM_TRIE CIDR rule (`egress_lpm_v4|v6`), exact cgroup_id then cgroup_id=0. */
static __always_inline int egress_decide(__u32 family, __u32 protocol,
					 __u32 addr_len, const void *addr,
					 __u32 port)
{
	/* RASA-002: Treat IPPROTO_MPTCP (262) identically to TCP, and check
	 * wildcard protocol=0 + IP-level TCP/UDP denies for non-TCP/UDP protocols. */
	__u32 eff_proto = (protocol == WARDEN_IPPROTO_MPTCP) ? IPPROTO_TCP : protocol;

	struct warden_egress_key key = {};
	key.family = family;
	key.protocol = eff_proto;
	key.port = (__u16)port;
	__builtin_memcpy(key.addr, addr, addr_len);

	struct warden_egress_rule *rule = bpf_map_lookup_elem(&egress_policy, &key);
	if (!rule && key.port != 0) {
		key.port = 0;
		rule = bpf_map_lookup_elem(&egress_policy, &key);
		/* DEFECT-01: Port-deny hints only trigger fail-closed on ext_overflow
		 * in warden_egress_pkt; normal connect/sendmsg must never over-block other ports. */
		if (rule && rule->deny == WARDEN_EGRESS_HINT_PORT_DENY)
			rule = NULL;
	}
	if (!rule) {
		struct warden_egress_key wkey = key;
		wkey.port = 0;
		wkey.protocol = 0;
		rule = bpf_map_lookup_elem(&egress_policy, &wkey);
		if (rule && rule->deny == WARDEN_EGRESS_HINT_PORT_DENY)
			rule = NULL;
	}
	if (!rule && eff_proto != IPPROTO_TCP && eff_proto != IPPROTO_UDP) {
		struct warden_egress_key ipkey = key;
		ipkey.port = 0;
		ipkey.protocol = IPPROTO_TCP;
		struct warden_egress_rule *r_tcp = bpf_map_lookup_elem(&egress_policy, &ipkey);
		if (r_tcp && r_tcp->deny == 1) {
			rule = r_tcp;
		} else {
			ipkey.protocol = IPPROTO_UDP;
			struct warden_egress_rule *r_udp = bpf_map_lookup_elem(&egress_policy, &ipkey);
			if (r_udp && r_udp->deny == 1)
				rule = r_udp;
		}
	}
	if (rule) {
		if (rule->deny == 0) {
			egress_count(WARDEN_EGRESS_HIT_ALLOW);
			return 1;
		}
		return egress_apply_deny_gate(false);
	}

	__u64 cgid = bpf_get_current_cgroup_id();
	__u64 now_ns = bpf_ktime_get_ns();
	struct warden_lpm_rule *lpm = NULL;
	if (family == AF_INET)
		lpm = egress_lpm_lookup_v4(cgid, addr, eff_proto, (__u16)port, now_ns);
	else if (family == AF_INET6)
		lpm = egress_lpm_lookup_v6(cgid, addr, eff_proto, (__u16)port, now_ns);

	/* RASA-098 / RASA-104: Fail-closed host containment latch checked AFTER
	 * exact-tuple lifelines, allowing only loopback or explicit extra_cidrs
	 * lifelines (generation == 0xFFFFFFFF). No narrower/expired LPM entry
	 * can shadow host containment. */
	if (egress_containment_armed()) {
		if (addr_is_loopback(family, addr)) {
			egress_count(WARDEN_EGRESS_HIT_ALLOW);
			return 1;
		}
		if (lpm && lpm->deny == 0 && lpm->generation == 0xFFFFFFFFu) {
			egress_count(WARDEN_EGRESS_HIT_ALLOW);
			return 1;
		}
		return egress_apply_deny_gate(false);
	}

	if (!lpm)
		return 1; /* no policy for this destination: allow */

	if (lpm->deny == 0) {
		egress_count(WARDEN_EGRESS_HIT_ALLOW);
		return 1;
	}

	/* A DENY rule matched. The arm gate is the difference between an audit
	 * record and a real refusal; default 0 means SHADOW (count, allow). */
	return egress_apply_deny_gate(false);
}

/* ── 19. cgroup/connect4: TCP (and any AF_INET) outbound connect ─────────── */
/* Copy the four IPv6 words out of the context one at a time. A single 16-byte
 * memcpy off a cgroup_sock_addr field would make the verifier split the access
 * itself; doing it explicitly keeps the rewrite to `sin6_addr.s6_addr32[n]` a
 * plain 32-bit load and leaves no pointer-to-context for it to second-guess. */
static __always_inline int egress_decide_v6(struct bpf_sock_addr *ctx)
{
	sock_proc_record(ctx);
	__u32 w0 = ctx->user_ip6[0];
	__u32 w1 = ctx->user_ip6[1];
	__u32 w2 = ctx->user_ip6[2];
	__u32 w3 = ctx->user_ip6[3];
	__u8 addr[16];
	__builtin_memcpy(&addr[0], &w0, 4);
	__builtin_memcpy(&addr[4], &w1, 4);
	__builtin_memcpy(&addr[8], &w2, 4);
	__builtin_memcpy(&addr[12], &w3, 4);

	/* F06: an IPv4-mapped IPv6 endpoint is the same logical IPv4 endpoint an
	 * operator writes as `a.b.c.d`. Canonicalize the exact mapped prefix here,
	 * before the key is built, so an AF_INET deny cannot be bypassed by the v6
	 * hook. Bytes 0..9 zero and bytes 10..11 0xffff are the complete mapped
	 * prefix; every other IPv6 address keeps its AF_INET6 key. */
	if (addr[0] == 0 && addr[1] == 0 && addr[2] == 0 && addr[3] == 0 &&
	    addr[4] == 0 && addr[5] == 0 && addr[6] == 0 && addr[7] == 0 &&
	    addr[8] == 0 && addr[9] == 0 && addr[10] == 0xff && addr[11] == 0xff)
		return egress_decide(AF_INET, ctx->protocol, 4, &addr[12],
				     ctx->user_port);

	return egress_decide(AF_INET6, ctx->protocol, 16, addr, ctx->user_port);
}

static __always_inline int egress_decide_v4(struct bpf_sock_addr *ctx)
{
	sock_proc_record(ctx);
	__u32 ip4 = ctx->user_ip4;
	return egress_decide(AF_INET, ctx->protocol, 4, &ip4, ctx->user_port);
}

/* ── 19. cgroup/connect4: TCP (and any AF_INET) outbound connect ─────────── */
SEC("cgroup/connect4")
int warden_egress_connect4(struct bpf_sock_addr *ctx)
{
	/* A mismatched family is not a policy deny: this program only judges
	 * AF_INET addresses, and cgroup/sock_addr uses 1=allow, 0=deny. */
	if (ctx->user_family != AF_INET)
		return 1;
	return egress_decide_v4(ctx);
}

/* ── 20. cgroup/connect6: AF_INET6 outbound connect ─────────────────────── */
SEC("cgroup/connect6")
int warden_egress_connect6(struct bpf_sock_addr *ctx)
{
	if (ctx->user_family != AF_INET6)
		return 1;
	return egress_decide_v6(ctx);
}

static __always_inline void emit_udp_sendmsg_telemetry(__u32 family, __u16 dport_host, const __u8 *daddr16)
{
	if (!sensor_emitting(CFG_CONNECT_EMIT))
		return;
	__u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	if (tgid == 0)
		return;
	struct warden_udp_send_key uk = {};
	uk.tgid = tgid;
	uk.dport = dport_host;
	uk.family = (__u16)family;
	__builtin_memcpy(uk.daddr, daddr16, WARDEN_ADDR_LEN);

	__u64 now_ns = bpf_ktime_get_ns();
	__u64 *last = bpf_map_lookup_elem(&udp_send_dedup, &uk);
	if (last && (now_ns - *last) < 5000000000ULL)
		return;
	bpf_map_update_elem(&udp_send_dedup, &uk, &now_ns, BPF_ANY);

	struct warden_event *e = warden_reserve_event(WARDEN_CONNECT);
	if (!e)
		return;
	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_CONNECT;
	fill_actor(e);
	fill_exe_inode(e, false);
	e->aux = (__u32)dport_host;
	e->aux2 = warden_net_aux2(family, IPPROTO_UDP);
	__builtin_memcpy(e->daddr, daddr16, WARDEN_ADDR_LEN);
	count_submit(WARDEN_CONNECT);
	bpf_ringbuf_submit(e, 0);
}

/* ── 21. cgroup/sendmsg4: unconnected UDP datagram destination ──────────── */
SEC("cgroup/sendmsg4")
int warden_egress_sendmsg4(struct bpf_sock_addr *ctx)
{
	if (ctx->user_family != AF_INET)
		return 1;
	__u8 daddr[WARDEN_ADDR_LEN] = {};
	__be32 ip4 = ctx->user_ip4;
	__builtin_memcpy(daddr, &ip4, 4);
	/* W8-HI-15: cgroup/sendmsg4 is invoked for connected TCP sendmsg() too.
	 * Only stamp UDP destination telemetry for SOCK_DGRAM/IPPROTO_UDP so TCP
	 * traffic is never mislabeled as UDP; policy still judges every socket. */
	if (ctx->type == SOCK_DGRAM && ctx->protocol == IPPROTO_UDP)
		emit_udp_sendmsg_telemetry(AF_INET, bpf_ntohs((__u16)ctx->user_port), daddr);
	return egress_decide_v4(ctx);
}

/* ── 22. cgroup/sendmsg6: unconnected IPv6 UDP datagram destination ─────── */
SEC("cgroup/sendmsg6")
int warden_egress_sendmsg6(struct bpf_sock_addr *ctx)
{
	if (ctx->user_family != AF_INET6)
		return 1;
	__u8 daddr[WARDEN_ADDR_LEN] = {};
	__u32 ip6[4] = { ctx->user_ip6[0], ctx->user_ip6[1], ctx->user_ip6[2], ctx->user_ip6[3] };
	__builtin_memcpy(daddr, ip6, 16);
	/* W8-HI-15 / R34-T1-01: UDP datagrams only for CONNECT telemetry, and
	 * canonicalize IPv4-mapped IPv6 (`::ffff:0:0/96`) to AF_INET before
	 * emitting telemetry / updating `udp_send_dedup` to match `egress_decide_v6`. */
	if (ctx->type == SOCK_DGRAM && ctx->protocol == IPPROTO_UDP) {
		if (daddr[0] == 0 && daddr[1] == 0 && daddr[2] == 0 && daddr[3] == 0 &&
		    daddr[4] == 0 && daddr[5] == 0 && daddr[6] == 0 && daddr[7] == 0 &&
		    daddr[8] == 0 && daddr[9] == 0 && daddr[10] == 0xff && daddr[11] == 0xff) {
			__u8 daddr4[WARDEN_ADDR_LEN] = {};
			__builtin_memcpy(daddr4, &daddr[12], 4);
			emit_udp_sendmsg_telemetry(AF_INET, bpf_ntohs((__u16)ctx->user_port), daddr4);
		} else {
			emit_udp_sendmsg_telemetry(AF_INET6, bpf_ntohs((__u16)ctx->user_port), daddr);
		}
	}
	return egress_decide_v6(ctx);
}

/* ── 23. cgroup_skb/egress: already-established socket packet cutoff ────── */
/* Enforces DENY rules even on pre-existing open connections (post-connect or
 * quarantined processes). Uses `bpf_skb_load_bytes` at L3 offsets so it stays
 * verifier-clean across kernels 5.10–6.12+. Shadow-first: drops only when BOTH
 * CFG_EGRESS_ARM == 1 and CFG_EGRESS_PKT_ARM == 1.
 *
 * Verifier architecture: the original single-function hook inlined packet
 * parsing, IPv6 extension-header walking, wire-tap telemetry, exact-policy
 * lookup and cgroup-ancestor LPM probing into one CFG. Every independent branch
 * multiplied the verifier state space of every later branch, and Linux 7.0
 * exceeded its 1,000,000 processed-instruction limit. The hook is therefore a
 * small orchestrator over four noinline BPF subprograms that exchange only a
 * fixed per-CPU scratch tuple. Each phase enters the verifier from a canonical
 * state, so its internal branches cannot multiply the next phase's complexity.
 * Phase order and every verdict rule are unchanged: non-IP -> deny gate, parse
 * -> wire tap -> DNS pending -> exact policy -> LPM/containment. Telemetry and
 * DNS pending still run before an exact-policy drop, exactly as before. */

struct warden_egress_pkt_state {
	__u32 family;
	__u32 proto;
	__u32 l4_off;
	__u16 sport_be;
	__u16 dport_be;
	__u8 ext_overflow;
	__u8 _pad[3];
	__u8 addr[16];
};

/* Result codes for phase subprograms: 0=drop, 1=allow, 2=continue. */
#define EGRESS_PKT_DROP 0
#define EGRESS_PKT_ALLOW 1
#define EGRESS_PKT_CONTINUE 2

static __attribute__((noinline)) int
egress_pkt_parse(struct __sk_buff *skb, struct warden_egress_pkt_state *st)
{
	__u16 eth_proto = bpf_ntohs((__u16)skb->protocol);
	__u32 family = 0;
	__u32 proto = 0;
	__u8 addr[16] = {};
	__u16 sport_be = 0;
	__u16 dport_be = 0;
	__u32 l4_off = 0;
	bool ext_overflow = false;

	if (eth_proto == ETH_P_IP) {
		struct iphdr iph = {};
		if (bpf_skb_load_bytes(skb, 0, &iph, sizeof(iph)) < 0)
			return egress_apply_deny_gate(true) ? EGRESS_PKT_ALLOW : EGRESS_PKT_DROP;
		if (iph.ihl < 5)
			return egress_apply_deny_gate(true) ? EGRESS_PKT_ALLOW : EGRESS_PKT_DROP;
		l4_off = ((__u32)iph.ihl) * 4;
		if (l4_off > 60)
			return egress_apply_deny_gate(true) ? EGRESS_PKT_ALLOW : EGRESS_PKT_DROP;
		family = AF_INET;
		proto = (__u32)iph.protocol;
		__builtin_memcpy(addr, &iph.daddr, 4);
		/* SEC-05: Only parse L4 ports on initial fragments (frag_off == 0). */
		bool is_non_initial_frag = (bpf_ntohs(iph.frag_off) & 0x1FFF) != 0;
		if (is_non_initial_frag)
			ext_overflow = true;
		if (!is_non_initial_frag && (proto == IPPROTO_TCP || proto == IPPROTO_UDP)) {
			if (bpf_skb_load_bytes(skb, l4_off, &sport_be, 2) < 0 ||
			    bpf_skb_load_bytes(skb, l4_off + 2, &dport_be, 2) < 0)
				return egress_apply_deny_gate(true) ? EGRESS_PKT_ALLOW : EGRESS_PKT_DROP;
		}
	} else if (eth_proto == ETH_P_IPV6) {
		struct ipv6hdr ip6h = {};
		if (bpf_skb_load_bytes(skb, 0, &ip6h, sizeof(ip6h)) < 0)
			return egress_apply_deny_gate(true) ? EGRESS_PKT_ALLOW : EGRESS_PKT_DROP;
		l4_off = sizeof(ip6h);
		proto = (__u32)ip6h.nexthdr;
		bool is_non_initial_frag = false;
		/* C-03 / SEC-05 / FINDING-004: Walk up to 8 IPv6 extension headers
		 * (Hop-by-Hop, Routing, Fragment, DestOpts, AH), checking Fragment offset. */
#pragma unroll
		for (int ext_i = 0; ext_i < 8; ext_i++) {
			if (proto == 0 || proto == 43 || proto == 60 ||
			    proto == 135 || proto == 139 || proto == 140) {
				__u8 eh[2] = {};
				if (bpf_skb_load_bytes(skb, l4_off, eh, 2) < 0)
					break;
				proto = (__u32)eh[0];
				l4_off += ((__u32)eh[1] + 1u) * 8u;
			} else if (proto == 44) {
				__u8 eh[4] = {};
				if (bpf_skb_load_bytes(skb, l4_off, eh, 4) < 0)
					break;
				__u16 frag_field = (((__u16)eh[2]) << 8) | (__u16)eh[3];
				if ((frag_field & 0xFFF8u) != 0)
					is_non_initial_frag = true;
				proto = (__u32)eh[0];
				l4_off += 8u;
			} else if (proto == 51) {
				__u8 eh[2] = {};
				if (bpf_skb_load_bytes(skb, l4_off, eh, 2) < 0)
					break;
				proto = (__u32)eh[0];
				l4_off += ((__u32)eh[1] + 2u) * 4u;
			} else {
				break;
			}
		}
		/* SEC-05 / FINDING-004 / WRD-04: If >8 extension headers or opaque
		 * headers (ESP=50, Mobility=135, HIP=139, Shim6=140) remain unparsed,
		 * mark ext_overflow and clear proto to 0 so both exact egress_policy
		 * (probed for TCP and UDP below) and LPM rules still enforce fail-closed. */
		if (proto == 0 || proto == 43 || proto == 44 || proto == 50 ||
		    proto == 51 || proto == 60 || proto == 135 || proto == 139 || proto == 140) {
			proto = 0;
			ext_overflow = true;
		}
		__u8 raw6[16];
		__builtin_memcpy(raw6, &ip6h.daddr, 16);
		if (is_non_initial_frag)
			ext_overflow = true;
		if (!is_non_initial_frag && (proto == IPPROTO_TCP || proto == IPPROTO_UDP)) {
			if (bpf_skb_load_bytes(skb, l4_off, &sport_be, 2) < 0 ||
			    bpf_skb_load_bytes(skb, l4_off + 2, &dport_be, 2) < 0)
				return egress_apply_deny_gate(true) ? EGRESS_PKT_ALLOW : EGRESS_PKT_DROP;
		}
		if (raw6[0] == 0 && raw6[1] == 0 && raw6[2] == 0 && raw6[3] == 0 &&
		    raw6[4] == 0 && raw6[5] == 0 && raw6[6] == 0 && raw6[7] == 0 &&
		    raw6[8] == 0 && raw6[9] == 0 && raw6[10] == 0xff && raw6[11] == 0xff) {
			family = AF_INET;
			__builtin_memcpy(addr, &raw6[12], 4);
		} else {
			family = AF_INET6;
			__builtin_memcpy(addr, raw6, 16);
		}
	} else {
		/* MH-04: non-IPv4/IPv6 Ethernet frames (e.g. ARP, LLDP, custom EtherTypes)
		 * cannot be parsed by the L3/L4 policy engine. Fail closed through the
		 * shared packet deny gate when both egress-arm switches are set; stay
		 * shadow-safe (pass) when unarmed. */
		return egress_apply_deny_gate(true);
	}

	__builtin_memset(st, 0, sizeof(*st));
	st->family = family;
	st->proto = proto;
	st->l4_off = l4_off;
	st->sport_be = sport_be;
	st->dport_be = dport_be;
	st->ext_overflow = ext_overflow ? 1u : 0u;
	__builtin_memcpy(st->addr, addr, 16);
	return EGRESS_PKT_CONTINUE;
}

static __attribute__((noinline)) void
egress_pkt_observe(struct __sk_buff *skb, const struct warden_egress_pkt_state *st)
{
	__u32 family = st->family;
	__u32 proto = st->proto;
	__u32 l4_off = st->l4_off;
	__u16 sport_be = st->sport_be;
	__u16 dport_be = st->dport_be;
	__u8 addr[16] = {};
	__builtin_memcpy(addr, st->addr, 16);

	wire_tap_inspect_skb(skb, false, family, proto, addr, sport_be, dport_be, l4_off);

	if (dport_be == bpf_htons(53) && wire_tap_enabled()) {
		__u16 txid_be = 0;
		bool is_resp = false;
		if (dns_hdr_extract(skb, proto, l4_off, &txid_be, &is_resp) && !is_resp) {
			struct warden_dns_req_key rkey = {};
			rkey.cgroup_id = bpf_skb_cgroup_id(skb);
			rkey.family = family;
			rkey.client_port_be = sport_be;
			rkey.txid_be = txid_be;
			__builtin_memcpy(rkey.server_addr, addr, 16);
			__u64 exp = bpf_ktime_get_ns() + 10000000000ULL;
			bpf_map_update_elem(&dns_pending_req, &rkey, &exp, BPF_ANY);
		}
	}
}

static __attribute__((noinline)) int
egress_pkt_exact(struct __sk_buff *skb, const struct warden_egress_pkt_state *st)
{
	(void)skb;
	__u32 family = st->family;
	__u32 proto = st->proto;
	__u16 dport_be = st->dport_be;
	__u8 addr[16] = {};
	__builtin_memcpy(addr, st->addr, 16);
	bool ext_overflow = st->ext_overflow != 0;

	struct warden_egress_key key = {};
	key.family = family;
	key.protocol = proto;
	key.port = dport_be;
	if (family == AF_INET)
		__builtin_memcpy(key.addr, addr, 4);
	else
		__builtin_memcpy(key.addr, addr, 16);

	struct warden_egress_rule *rule = NULL;
	if (ext_overflow) {
		/* FINDING-004 / R12-M-01: egress_policy keys use protocol 6 (TCP), 17 (UDP),
		 * or wildcard 0; when >8 IPv6 extension headers or fragments obscure L4,
		 * fail-closed if any wildcard, TCP, or UDP IP-level DENY exists. */
		key.port = 0;
		key.protocol = 0;
		rule = bpf_map_lookup_elem(&egress_policy, &key);
		if (!rule || rule->deny == 0) {
			key.protocol = IPPROTO_TCP;
			struct warden_egress_rule *tcp_rule = bpf_map_lookup_elem(&egress_policy, &key);
			if (tcp_rule && tcp_rule->deny != 0)
				rule = tcp_rule;
		}
		if (!rule || rule->deny == 0) {
			key.protocol = IPPROTO_UDP;
			struct warden_egress_rule *udp_rule = bpf_map_lookup_elem(&egress_policy, &key);
			if (udp_rule && udp_rule->deny != 0)
				rule = udp_rule;
		}
	} else {
		rule = bpf_map_lookup_elem(&egress_policy, &key);
		if (!rule && key.port != 0) {
			key.port = 0;
			rule = bpf_map_lookup_elem(&egress_policy, &key);
			/* WRD-04: Port-deny hints only trigger fail-closed on ext_overflow. */
			if (rule && rule->deny == WARDEN_EGRESS_HINT_PORT_DENY)
				rule = NULL;
		}
		/* WARDEN-V6-10: Exact-policy wildcard protocol=0 fallback, and for
		 * non-TCP/UDP protocols (ICMP, SCTP, GRE, raw IP) enforce any IP-level
		 * exact DENY (deny == 1, port == 0) so non-TCP/UDP cannot bypass exact denies. */
		if (!rule) {
			struct warden_egress_key wkey = key;
			wkey.port = 0;
			wkey.protocol = 0;
			rule = bpf_map_lookup_elem(&egress_policy, &wkey);
			if (rule && rule->deny == WARDEN_EGRESS_HINT_PORT_DENY)
				rule = NULL;
		}
		if (!rule && proto != IPPROTO_TCP && proto != IPPROTO_UDP) {
			struct warden_egress_key ipkey = key;
			ipkey.port = 0;
			ipkey.protocol = IPPROTO_TCP;
			struct warden_egress_rule *r_tcp = bpf_map_lookup_elem(&egress_policy, &ipkey);
			if (r_tcp && r_tcp->deny == 1) {
				rule = r_tcp;
			} else {
				ipkey.protocol = IPPROTO_UDP;
				struct warden_egress_rule *r_udp = bpf_map_lookup_elem(&egress_policy, &ipkey);
				if (r_udp && r_udp->deny == 1)
					rule = r_udp;
			}
		}
	}
	if (rule) {
		if (rule->deny == 0)
			return EGRESS_PKT_ALLOW;
		return egress_apply_deny_gate(true) ? EGRESS_PKT_ALLOW : EGRESS_PKT_DROP;
	}
	return EGRESS_PKT_CONTINUE;
}

static __attribute__((noinline)) struct warden_lpm_rule *
egress_pkt_lpm_v4(struct __sk_buff *skb, const __u8 *addr, __u64 proto_port,
		  __u64 now_ns, __u32 ext_overflow)
{
	__u8 a4[4] = {};
	__builtin_memcpy(a4, addr, 4);
	return egress_skb_lpm_lookup_v4(skb, a4, proto_port, now_ns, ext_overflow);
}

static __attribute__((noinline)) struct warden_lpm_rule *
egress_pkt_lpm_v6(struct __sk_buff *skb, const __u8 *addr, __u64 proto_port,
		  __u64 now_ns, __u32 ext_overflow)
{
	__u8 a6[16] = {};
	__builtin_memcpy(a6, addr, 16);
	return egress_skb_lpm_lookup_v6(skb, a6, proto_port, now_ns, ext_overflow);
}

static __attribute__((noinline)) int
egress_pkt_lpm(struct __sk_buff *skb, const struct warden_egress_pkt_state *st)
{
	__u32 family = st->family;
	__u32 proto = st->proto;
	__u16 dport_be = st->dport_be;
	__u8 addr[16] = {};
	__builtin_memcpy(addr, st->addr, 16);
	__u32 ext_overflow = st->ext_overflow != 0 ? 1u : 0u;

	__u64 now_ns = bpf_ktime_get_ns();
	__u64 proto_port = (((__u64)proto) << 16) | (__u64)dport_be;
	struct warden_lpm_rule *lpm = NULL;
	if (family == AF_INET)
		lpm = egress_pkt_lpm_v4(skb, addr, proto_port, now_ns, ext_overflow);
	else
		lpm = egress_pkt_lpm_v6(skb, addr, proto_port, now_ns, ext_overflow);

	if (egress_containment_armed()) {
		if (addr_is_loopback(family, addr))
			return EGRESS_PKT_ALLOW;
		if (lpm && lpm->deny == 0 && lpm->generation == 0xFFFFFFFFu)
			return EGRESS_PKT_ALLOW;
		return egress_apply_deny_gate(true) ? EGRESS_PKT_ALLOW : EGRESS_PKT_DROP;
	}

	if (!lpm || lpm->deny == 0)
		return EGRESS_PKT_ALLOW;
	if (lpm->pkt_enforce == 0)
		return EGRESS_PKT_ALLOW;
	return egress_apply_deny_gate(true) ? EGRESS_PKT_ALLOW : EGRESS_PKT_DROP;
}

SEC("cgroup_skb/egress")
int warden_egress_pkt(struct __sk_buff *skb)
{
	__u16 eth_proto = bpf_ntohs((__u16)skb->protocol);
	if (eth_proto != ETH_P_IP && eth_proto != ETH_P_IPV6) {
		/* MH-04: non-IPv4/IPv6 Ethernet frames (e.g. ARP, LLDP, custom EtherTypes)
		 * cannot be parsed by the L3/L4 policy engine. Fail closed through the
		 * shared packet deny gate when both egress-arm switches are set; stay
		 * shadow-safe (pass) when unarmed. */
		return egress_apply_deny_gate(true);
	}

	/* H-03: keep the per-packet scratch tuple on this invocation's stack so a
	 * re-entrant cgroup_skb/egress run on the same CPU can never overwrite the
	 * packet state another invocation is still evaluating. The noinline phase
	 * helpers receive this stack pointer directly (verifier-supported since
	 * Linux 4.16); no shared per-CPU map slot exists. */
	struct warden_egress_pkt_state st = {};

	int rc = egress_pkt_parse(skb, &st);
	if (rc != EGRESS_PKT_CONTINUE)
		return rc == EGRESS_PKT_ALLOW ? 1 : 0;

	egress_pkt_observe(skb, &st);

	rc = egress_pkt_exact(skb, &st);
	if (rc != EGRESS_PKT_CONTINUE)
		return rc == EGRESS_PKT_ALLOW ? 1 : 0;

	return egress_pkt_lpm(skb, &st);
}

/* ── 24. cgroup_skb/ingress: DNS response metadata capture & cookie correlation ─ */
SEC("cgroup_skb/ingress")
int warden_wire_ingress(struct __sk_buff *skb)
{
	if (!wire_tap_enabled())
		return 1;

	__u16 eth_proto = bpf_ntohs((__u16)skb->protocol);
	__u32 family = 0;
	__u32 proto = 0;
	__u8 addr[16] = {};
	__u16 sport_be = 0;
	__u16 dport_be = 0;
	__u32 l4_off = 0;

	if (eth_proto == ETH_P_IP) {
		struct iphdr iph = {};
		if (bpf_skb_load_bytes(skb, 0, &iph, sizeof(iph)) < 0)
			return 1;
		if (iph.ihl < 5)
			return 1;
		l4_off = ((__u32)iph.ihl) * 4;
		if (l4_off > 60)
			return 1;
		family = AF_INET;
		proto = (__u32)iph.protocol;
		__builtin_memcpy(addr, &iph.saddr, 4);
		/* SEC-05 (ingress parity): Ignore non-initial IPv4 fragments. */
		if ((bpf_ntohs(iph.frag_off) & 0x1FFF) != 0)
			return 1;
		if (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {
			if (bpf_skb_load_bytes(skb, l4_off, &sport_be, 2) < 0)
				sport_be = 0;
			if (bpf_skb_load_bytes(skb, l4_off + 2, &dport_be, 2) < 0)
				dport_be = 0;
		}
	} else if (eth_proto == ETH_P_IPV6) {
		struct ipv6hdr ip6h = {};
		if (bpf_skb_load_bytes(skb, 0, &ip6h, sizeof(ip6h)) < 0)
			return 1;
		l4_off = sizeof(ip6h);
		proto = (__u32)ip6h.nexthdr;
		/* C-03 / SEC-05 / R42-T1-02: Walk up to 8 IPv6 extension headers on ingress
		 * wire-tap, ignoring non-initial fragments so payload bytes are never parsed
		 * as L4, and explicitly record ext_overflow telemetry if headers exceed 8. */
		bool ext_overflow = false;
#pragma clang loop unroll(disable)
		for (int ext_i = 0; ext_i < 8; ext_i++) {
			if (proto == 0 || proto == 43 || proto == 60) {
				__u8 eh[2] = {};
				if (bpf_skb_load_bytes(skb, l4_off, eh, 2) < 0)
					break;
				proto = (__u32)eh[0];
				l4_off += ((__u32)eh[1] + 1u) * 8u;
			} else if (proto == 44) {
				__u8 eh[4] = {};
				if (bpf_skb_load_bytes(skb, l4_off, eh, 4) < 0)
					break;
				__u16 frag_field = (((__u16)eh[2]) << 8) | (__u16)eh[3];
				if ((frag_field & 0xFFF8u) != 0)
					return 1;
				proto = (__u32)eh[0];
				l4_off += 8u;
			} else if (proto == 51) {
				__u8 eh[2] = {};
				if (bpf_skb_load_bytes(skb, l4_off, eh, 2) < 0)
					break;
				proto = (__u32)eh[0];
				l4_off += ((__u32)eh[1] + 2u) * 4u;
			} else {
				break;
			}
		}
		if (proto == 0 || proto == 43 || proto == 44 || proto == 51 || proto == 60) {
			ext_overflow = true;
			wire_count(WARDEN_WIRE_STAT_DROP);
		}
		if (ext_overflow)
			return 1;
		__u8 raw6[16];
		__builtin_memcpy(raw6, &ip6h.saddr, 16);
		if (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {
			if (bpf_skb_load_bytes(skb, l4_off, &sport_be, 2) < 0)
				sport_be = 0;
			if (bpf_skb_load_bytes(skb, l4_off + 2, &dport_be, 2) < 0)
				dport_be = 0;
		}
		if (raw6[0] == 0 && raw6[1] == 0 && raw6[2] == 0 && raw6[3] == 0 &&
		    raw6[4] == 0 && raw6[5] == 0 && raw6[6] == 0 && raw6[7] == 0 &&
		    raw6[8] == 0 && raw6[9] == 0 && raw6[10] == 0xff && raw6[11] == 0xff) {
			family = AF_INET;
			__builtin_memcpy(addr, &raw6[12], 4);
		} else {
			family = AF_INET6;
			__builtin_memcpy(addr, raw6, 16);
		}
	} else {
		return 1;
	}

	if (sport_be == bpf_htons(53)) {
		/* W8-HI-13: Forward TCP/53 stream chunks directly to wire_tap_inspect_skb
		 * for stateful RFC 1035/7766 userspace reassembly; keep dns_pending_req
		 * anti-spoofing strictly on UDP/53. */
		if (proto == IPPROTO_TCP) {
			wire_tap_inspect_skb(skb, true, family, proto, addr, sport_be, dport_be, l4_off);
			return 1;
		}
		__u16 txid_be = 0;
		bool is_resp = false;
		if (!dns_hdr_extract(skb, proto, l4_off, &txid_be, &is_resp) || !is_resp)
			return 1;
		struct warden_dns_req_key rkey = {};
		rkey.cgroup_id = bpf_skb_cgroup_id(skb);
		rkey.family = family;
		rkey.client_port_be = dport_be;
		rkey.txid_be = txid_be;
		__builtin_memcpy(rkey.server_addr, addr, 16);
		__u64 *exp = bpf_map_lookup_elem(&dns_pending_req, &rkey);
		__u64 now_ns = bpf_ktime_get_ns();
		if (!exp || now_ns > *exp)
			return 1;
		bpf_map_delete_elem(&dns_pending_req, &rkey);
		wire_tap_inspect_skb(skb, true, family, proto, addr, sport_be, dport_be, l4_off);
	}
	return 1;
}
/* freshness-probe */


/* ── 13. Real-time process lifecycle: sched_process_fork & sched_process_exit ─
 * Feeds userspace ProcessIdentityEngine with exact kernel-speed parent->child
 * edges and thread-group-leader exits so short-lived processes never vanish
 * between execve and /proc enrichment. Zero loops, strictly bounded, gated by
 * CFG_EXEC_EMIT. */
/* W8-M01: Hook wake_up_new_task so we can filter strictly to new thread-group
 * leaders (child_pid == child_tgid), symmetrically matching warden_on_exit and
 * excluding CLONE_THREAD worker threads that would orphan taint/lineage state. */
static __always_inline int do_warden_on_fork(struct task_struct *p)
{
	__u64 cur_id = bpf_get_current_pid_tgid();
	__u32 parent_tgid = (__u32)(cur_id >> 32);
	__u32 child_pid = (__u32)BPF_CORE_READ(p, pid);
	__u32 child_tgid = (__u32)BPF_CORE_READ(p, tgid);

	if (parent_tgid != 0 && child_tgid != 0 && child_tgid != parent_tgid) {
		__u32 *ptaint = bpf_map_lookup_elem(&guard_task_taint, &parent_tgid);
		if (ptaint && *ptaint != 0) {
			__u32 val = *ptaint;
			bpf_map_update_elem(&guard_task_taint, &child_tgid, &val, BPF_ANY);
		}
	}

	if (!sensor_emitting(CFG_EXEC_EMIT))
		return 0;

	if (child_pid == 0 || child_pid != child_tgid || child_pid == parent_tgid)
		return 0;

	struct warden_event *e = warden_reserve_event(WARDEN_PROC_FORK);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_PROC_FORK;
	fill_actor(e);
	e->actor_pid = parent_tgid;
	e->actor_tid = (__u32)cur_id;
	e->target_pid = child_pid;

	count_submit(WARDEN_PROC_FORK);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("kprobe/wake_up_new_task")
int BPF_KPROBE(warden_on_fork, struct task_struct *p)
{
	return do_warden_on_fork(p);
}

SEC("fentry/wake_up_new_task")
int BPF_PROG(warden_on_fork_fentry, struct task_struct *p)
{
	return do_warden_on_fork(p);
}

SEC("tp/sched/sched_process_exit")
int warden_on_exit(struct trace_event_raw_sched_process_exit *ctx)
{
	__u64 id = bpf_get_current_pid_tgid();
	/* Always reap any per-thread in-flight syscall stash entries on thread exit
	 * so tasks killed mid-connect/accept/set*id never leak the 4096-entry maps. */
	bpf_map_delete_elem(&connect_pending, &id);
	bpf_map_delete_elem(&accept_pending, &id);
	bpf_map_delete_elem(&cred_pending, &id);

	/* RC7-REG-01 / R12-M-03: Linux decrements `signal->live` BEFORE invoking
	 * `trace_sched_process_exit`, so when `live > 0` sibling threads still run.
	 * Always reap task taint when `live <= 0`, even when CFG_EXEC_EMIT is off,
	 * so recycled tgids never inherit stale taint. */
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	int live = BPF_CORE_READ(task, signal, live.counter);
	__u32 tgid = (__u32)(id >> 32);
	if (tgid == 0 || live > 0)
		return 0;

	bpf_map_delete_elem(&guard_task_taint, &tgid);

	if (!sensor_emitting(CFG_EXEC_EMIT))
		return 0;

	struct warden_event *e = warden_reserve_event(WARDEN_PROC_EXIT);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_PROC_EXIT;
	fill_actor(e);

	count_submit(WARDEN_PROC_EXIT);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ── 14. In-memory fileless shellcode / W^X violation guard (T1055 / T1620) ──
 * security_file_mprotect(struct vm_area_struct *vma, unsigned long reqprot,
 *                        unsigned long prot)
 * Strict zero-noise kernel filter: emits ONLY when a process requests
 * PROT_EXEC on anonymous memory (vma->vm_file == NULL, e.g. heap/stack/mmap
 * shellcode staging) OR requests simultaneous PROT_WRITE | PROT_EXEC (RWX). */
static __always_inline int do_warden_on_mprotect(struct vm_area_struct *vma, unsigned long reqprot, unsigned long prot)
{
	unsigned long eff_prot = expand_read_implies_exec(reqprot | prot);
	if (!(eff_prot & PROT_EXEC))
		return 0;

	if (!vma)
		return 0;

	struct file *vm_file = BPF_CORE_READ(vma, vm_file);
	/* W4-H06: Anonymous RW -> RX mprotect() transitions taint via kprobe/fentry
	 * (before sensor_emitting check) so muted telemetry never disables tainting.
	 * W8-HI-08 + C16B-01: Anonymous PROT_EXEC taints the task against
	 * WARDEN_GUARD_REQUIRE_EXE; kprobe/fentry arguments allow the NULL check. */
	taint_exec_mmap(vm_file);

	if (!sensor_emitting(CFG_EXEC_EMIT))
		return 0;
	/* RASA-051: Treat memfd / tmpfs / unlinked file mappings the same as
	 * anonymous PROT_EXEC memory so RW->RX W^X-compliant memfd execution triggers. */
	bool is_anon = (vm_file == NULL) || (classify_file_backing(vm_file) != 0);
	bool is_rwx = ((eff_prot & PROT_WRITE) != 0);

	if (!is_anon && !is_rwx)
		return 0;

	struct warden_event *e = warden_reserve_event(WARDEN_MPROTECT);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_MPROTECT;
	fill_actor(e);
	fill_exe_inode(e, false);
	e->aux = (__u32)(eff_prot & 0xFF);
	e->aux2 = is_anon ? 1u : 0u;
	__u64 start = BPF_CORE_READ(vma, vm_start);
	__u64 end = BPF_CORE_READ(vma, vm_end);
	e->cap_old = start;
	e->cap_new = (end > start) ? (end - start) : 0;

	count_submit(WARDEN_MPROTECT);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("kprobe/security_file_mprotect")
int BPF_KPROBE(warden_on_mprotect, struct vm_area_struct *vma,
	       unsigned long reqprot, unsigned long prot)
{
	return do_warden_on_mprotect(vma, reqprot, prot);
}

SEC("fentry/security_file_mprotect")
int BPF_PROG(warden_on_mprotect_fentry, struct vm_area_struct *vma, unsigned long reqprot, unsigned long prot)
{
	return do_warden_on_mprotect(vma, reqprot, prot);
}

/* ── 14b. Anonymous mmap(PROT_WRITE | PROT_EXEC) staging guard (T1055 / T1620) ─
 * security_mmap_file(struct file *file, unsigned long prot, unsigned long flags)
 * is the function that runs before the mapping is created. A kprobe is used
 * here because an LSM mmap_file hook cannot see `file == NULL`: the kernel BTF
 * prototype marks the hook argument as trusted, so the verifier prunes the
 * null branch. In a kprobe the argument is an ordinary scalar and the null test
 * is real. Observe-only, with the same WARDEN_MPROTECT record and aux2=2 that
 * userspace already decodes as `mmap_anon_rwx`. File-backed mappings are left
 * to the LSM hook above so guarded-file enforcement is unchanged. */
SEC("kprobe/security_mmap_file")
int BPF_KPROBE(warden_on_mmap, struct file *file, unsigned long prot,
	       unsigned long flags)
{
	/* W8-M06 + RASA-051 + C16B-01: Expand READ_IMPLIES_EXEC personality before
	 * evaluating RWX and memfd/tmpfs/unlinked PROT_EXEC. */
	unsigned long eff_prot = expand_read_implies_exec(prot);
	/* W4-H06: Anonymous executable mappings (RWX) taint via kprobe (not the
	 * trusted LSM pointer) and run before sensor_emitting. */
	if (!file && ((prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC))) {
		__u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
		set_task_taint(tgid, WARDEN_TASK_TAINT_UNTRUSTED_EXEC_MMAP);
	}
	if (eff_prot & PROT_EXEC)
		taint_exec_mmap(file);

	if (!sensor_emitting(CFG_EXEC_EMIT))
		return 0;

	__u32 fflags = file ? classify_file_backing(file) : 0;
	bool is_rwx = ((eff_prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC));
	bool is_memfd_exec = ((eff_prot & PROT_EXEC) != 0) && (fflags != 0);
	if (!is_rwx && !is_memfd_exec)
		return 0;

	struct warden_event *e = warden_reserve_event(WARDEN_MPROTECT);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_MPROTECT;
	fill_actor(e);
	fill_exe_inode(e, false);
	e->aux = (__u32)(eff_prot & 0xFF);
	e->aux2 = (file == NULL) ? 2u : (is_rwx ? 3u : 4u);

	count_submit(WARDEN_MPROTECT);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ── 15. set*id LSM attempt/result probes (BLIND-SPOT-1: 6/6 coverage) ───────
 * Observes security_task_fix_setuid / security_task_fix_setgid /
 * security_task_fix_setgroups entry and return without mutating any LSM
 * verdict (detection-only, gated by CFG_CRED_ATTEMPT_EMIT).
 * Map `cred_pending` is declared alongside `accept_pending` so `warden_on_exit`
 * can reap stale entries on thread exit. */

static __always_inline int emit_cred_attempt_entry(struct cred *new_cred,
						   __u32 hook, __u32 flags)
{
	if (!sensor_emitting(CFG_CRED_ATTEMPT_EMIT))
		return 0;

	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tid = (__u32)pid_tgid;
	struct warden_cred_attempt rec = {};
	rec.phase = WARDEN_CRED_ATTEMPT_ENTRY;
	rec.hook = hook;
	rec.flags = flags;
	rec.ret = 0;
	if (new_cred) {
		rec.uid = BPF_CORE_READ(new_cred, uid.val);
		rec.euid = BPF_CORE_READ(new_cred, euid.val);
		rec.suid = BPF_CORE_READ(new_cred, suid.val);
		rec.fsuid = BPF_CORE_READ(new_cred, fsuid.val);
		rec.gid = BPF_CORE_READ(new_cred, gid.val);
		rec.egid = BPF_CORE_READ(new_cred, egid.val);
		rec.sgid = BPF_CORE_READ(new_cred, sgid.val);
		rec.fsgid = BPF_CORE_READ(new_cred, fsgid.val);
		rec.new_cap_eff = read_cap_effective(new_cred);
		rec.ngroups = (__u32)BPF_CORE_READ(new_cred, group_info, ngroups);
	}
	rec.thread_id = tid;

	bpf_map_update_elem(&cred_pending, &pid_tgid, &rec, BPF_ANY);

	struct warden_event *e = warden_reserve_event(WARDEN_CRED_ATTEMPT);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_CRED_ATTEMPT;
	fill_actor(e);
	__builtin_memcpy(e->filename, &rec, sizeof(rec));
	count_submit(WARDEN_CRED_ATTEMPT);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

static __always_inline int emit_cred_attempt_result(__u32 hook, int ret)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tid = (__u32)pid_tgid;
	struct warden_cred_attempt *stashed = bpf_map_lookup_elem(&cred_pending, &pid_tgid);
	if (!stashed || stashed->hook != hook)
		return 0;

	struct warden_cred_attempt rec = *stashed;
	bpf_map_delete_elem(&cred_pending, &pid_tgid);

	if (!sensor_emitting(CFG_CRED_ATTEMPT_EMIT))
		return 0;

	rec.phase = WARDEN_CRED_ATTEMPT_RESULT;
	rec.hook = hook;
	rec.ret = (__s32)ret;
	rec.thread_id = tid;

	struct warden_event *e = warden_reserve_event(WARDEN_CRED_ATTEMPT);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_CRED_ATTEMPT;
	fill_actor(e);
	__builtin_memcpy(e->filename, &rec, sizeof(rec));
	count_submit(WARDEN_CRED_ATTEMPT);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("kprobe/security_task_fix_setuid")
int BPF_KPROBE(warden_on_fix_setuid_entry, struct cred *new_cred,
	       const struct cred *old_cred, int flags)
{
	return emit_cred_attempt_entry(new_cred, WARDEN_CRED_ATTEMPT_SETUID, (__u32)flags);
}

SEC("kretprobe/security_task_fix_setuid")
int BPF_KRETPROBE(warden_on_fix_setuid_result, int ret)
{
	return emit_cred_attempt_result(WARDEN_CRED_ATTEMPT_SETUID, ret);
}

SEC("kprobe/security_task_fix_setgid")
int BPF_KPROBE(warden_on_fix_setgid_entry, struct cred *new_cred,
	       const struct cred *old_cred, int flags)
{
	return emit_cred_attempt_entry(new_cred, WARDEN_CRED_ATTEMPT_SETGID, (__u32)flags);
}

SEC("kretprobe/security_task_fix_setgid")
int BPF_KRETPROBE(warden_on_fix_setgid_result, int ret)
{
	return emit_cred_attempt_result(WARDEN_CRED_ATTEMPT_SETGID, ret);
}

SEC("kprobe/security_task_fix_setgroups")
int BPF_KPROBE(warden_on_fix_setgroups_entry, struct cred *new_cred,
	       const struct cred *old_cred)
{
	return emit_cred_attempt_entry(new_cred, WARDEN_CRED_ATTEMPT_SETGROUPS, 0u);
}

SEC("kretprobe/security_task_fix_setgroups")
int BPF_KRETPROBE(warden_on_fix_setgroups_result, int ret)
{
	return emit_cred_attempt_result(WARDEN_CRED_ATTEMPT_SETGROUPS, ret);
}

/* ── 25. XDP wire shield & stateless SYNPROXY (Phase 3 V3) ──────────────────── */

#ifndef ETH_P_8021Q
#define ETH_P_8021Q 0x8100
#endif
#ifndef ETH_P_8021AD
#define ETH_P_8021AD 0x88A8
#endif
#ifndef IPPROTO_TCP
#define IPPROTO_TCP 6
#endif

struct warden_vlan_hdr {
	__be16 tci;
	__be16 encap_proto;
};

struct warden_xdp_v6_addr {
	__u8 addr[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct warden_xdp_cfg);
} xdp_policy_cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, WARDEN_XDP_ALLOW_MAX);
	__type(key, struct warden_xdp_lpm_v4_key);
	__type(value, __u32);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} xdp_allow_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, WARDEN_XDP_ALLOW_MAX);
	__type(key, struct warden_xdp_lpm_v6_key);
	__type(value, __u32);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} xdp_allow_v6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, WARDEN_XDP_SHUN_MAX);
	__type(key, struct warden_xdp_lpm_v4_key);
	__type(value, struct warden_xdp_shun_val);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} xdp_shun_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, WARDEN_XDP_SHUN_MAX);
	__type(key, struct warden_xdp_lpm_v6_key);
	__type(value, struct warden_xdp_shun_val);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} xdp_shun_v6 SEC(".maps");

/* R30-T1-02: Exact-match covering-prefix companion hash maps for xdp_shun_v4/v6. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, WARDEN_XDP_SHUN_MAX);
	__type(key, struct warden_xdp_lpm_v4_key);
	__type(value, struct warden_xdp_shun_val);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} xdp_shun_cov_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, WARDEN_XDP_SHUN_MAX);
	__type(key, struct warden_xdp_lpm_v6_key);
	__type(value, struct warden_xdp_shun_val);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} xdp_shun_cov_v6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
	__uint(max_entries, WARDEN_XDP_RL_MAX);
	__type(key, __u32);
	__type(value, struct warden_xdp_rl_state);
} xdp_rl_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
	__uint(max_entries, WARDEN_XDP_RL_MAX);
	__type(key, struct warden_xdp_v6_addr);
	__type(value, struct warden_xdp_rl_state);
} xdp_rl_v6 SEC(".maps");

struct warden_xdp_miss_win {
	__u64 window_sec;
	__u32 new_inserts;
	__u32 _pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, struct warden_xdp_miss_win);
} xdp_rl_miss_window SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, WARDEN_XDP_STATS);
	__type(key, __u32);
	__type(value, __u64);
} xdp_stats SEC(".maps");

static __always_inline void xdp_stat_inc(__u32 idx)
{
	__u64 *cnt = bpf_map_lookup_elem(&xdp_stats, &idx);
	if (cnt)
		*cnt += 1;
}

static __always_inline __u32 xdp_get_mode(void)
{
	__u32 k = CFG_XDP_MODE;
	__u32 *v = bpf_map_lookup_elem(&runtime_cfg, &k);
	return v ? *v : WARDEN_XDP_DISABLED;
}

static __always_inline bool xdp_synproxy_armed(void)
{
	__u32 k = CFG_XDP_SYNPROXY_ARM;
	__u32 *v = bpf_map_lookup_elem(&runtime_cfg, &k);
	return v && *v != 0;
}

static __always_inline bool xdp_ipv6_eq(const void *a, const void *b)
{
	const __u32 *pa = (const __u32 *)a;
	const __u32 *pb = (const __u32 *)b;
	return pa[0] == pb[0] && pa[1] == pb[1] && pa[2] == pb[2] && pa[3] == pb[3];
}

static __always_inline int xdp_verdict_drop(__u32 stat_drop_idx, __u32 mode)
{
	if (mode != WARDEN_XDP_ARMED) {
		xdp_stat_inc(WARDEN_XDP_STAT_SHADOW_WOULD_DROP);
		return XDP_PASS;
	}
	xdp_stat_inc(stat_drop_idx);
	return XDP_DROP;
}

/* H-03: walk every less-specific active shun after the longest-prefix lookup
 * lands on an expired entry. The old fixed ladder ({31,24,16,8,0} for IPv4,
 * {127,64,48,32,0} for IPv6) skipped active intermediate prefixes such as /28
 * or /56 that were shadowed by a more-specific expired key. Each value now
 * carries its own prefix length, so after an expired match we probe at
 * (prefixlen - 1) to get the next less-specific match, then jump below that
 * entry's stored prefix length. Progress is strictly decreasing, so the loop
 * is bounded by the address width and never revisits an entry. */
static __always_inline int xdp_shun_v4_match(
	const struct warden_xdp_lpm_v4_key *key, __u64 now_ns)
{
	struct warden_xdp_lpm_v4_key probe_key = *key;
	struct warden_xdp_shun_val *shun =
		bpf_map_lookup_elem(&xdp_shun_v4, &probe_key);
	if (!shun)
		return 0;
	if (shun->expires_ns == 0 || now_ns < shun->expires_ns)
		return 1;

	/* R30-T1-02: Walk every covering prefix via exact-match xdp_shun_cov_v4,
	 * clearing one host bit per step so expired narrower shuns never shadow
	 * active broader CIDRs. More-specific prefixes than the expired match are
	 * probed too; any active one would have been returned by the LPM lookup
	 * above, so only expired entries can match there. Avoiding a bounded
	 * scalar compare keeps this loop verifier-friendly on 5.15-6.x. */
#pragma clang loop unroll(disable)
	for (int p = 31; p >= 0; p--) {
		probe_key.addr[p >> 3] &= (__u8)~(0x80u >> (p & 7));
		probe_key.prefixlen = (__u32)p;
		struct warden_xdp_shun_val *cov =
			bpf_map_lookup_elem(&xdp_shun_cov_v4, &probe_key);
		if (cov && (cov->expires_ns == 0 || now_ns < cov->expires_ns))
			return 1;
	}
	return 0;
}

static __always_inline int xdp_shun_v6_match(
	const struct warden_xdp_lpm_v6_key *key, __u64 now_ns)
{
	struct warden_xdp_lpm_v6_key probe_key = *key;
	struct warden_xdp_shun_val *shun =
		bpf_map_lookup_elem(&xdp_shun_v6, &probe_key);
	if (!shun)
		return 0;
	if (shun->expires_ns == 0 || now_ns < shun->expires_ns)
		return 1;

	/* R30-T1-02: Walk every covering IPv6 prefix via exact-match
	 * xdp_shun_cov_v6 (see v4 helper: probing more-specific prefixes is
	 * harmless because any active one would have won the LPM lookup). */
#pragma clang loop unroll(disable)
	for (int p = 127; p >= 0; p--) {
		probe_key.addr[p >> 3] &= (__u8)~(0x80u >> (p & 7));
		probe_key.prefixlen = (__u32)p;
		struct warden_xdp_shun_val *cov =
			bpf_map_lookup_elem(&xdp_shun_cov_v6, &probe_key);
		if (cov && (cov->expires_ns == 0 || now_ns < cov->expires_ns))
			return 1;
	}
	return 0;
}

static __always_inline __u64 rotl64(__u64 v, int bits)
{
	return (v << bits) | (v >> (64 - bits));
}

/* Stateless 4-round ARX mixer for line-rate TCP SYN-cookie generation. */
static __always_inline __u32 xdp_syn_cookie(__u64 secret, __be32 saddr,
					    __be32 daddr, __be16 sport,
					    __be16 dport, __u32 client_seq,
					    __u32 gen_bit)
{
	__u64 v0 = secret ^ 0x736f6d6570736575ULL;
	__u64 v1 = ((__u64)saddr << 32) | (__u64)daddr;
	__u64 v2 = ((__u64)sport << 48) | ((__u64)dport << 32) | (__u64)client_seq;
	__u64 v3 = secret ^ 0x646f72616e646f6dULL;

	for (int i = 0; i < 4; i++) {
		v0 += v1; v1 = rotl64(v1, 13); v1 ^= v0; v0 = rotl64(v0, 32);
		v2 += v3; v3 = rotl64(v3, 16); v3 ^= v2;
		v0 += v3; v3 = rotl64(v3, 21); v3 ^= v0;
		v2 += v1; v1 = rotl64(v1, 17); v1 ^= v2; v2 = rotl64(v2, 32);
	}
	__u64 mixed = v0 ^ v1 ^ v2 ^ v3;
	return ((__u32)(mixed >> 32) & 0xffffff00U) | ((gen_bit & 1U) << 7) | 0x05U;
}

static __always_inline __sum16 xdp_ipv4_csum(const struct iphdr *iph)
{
	const __u16 *words = (const __u16 *)iph;
	__u32 sum = 0;

#pragma unroll
	for (int i = 0; i < 10; i++)
		sum += words[i];

	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	return (__sum16)(~sum);
}

/* WARDEN-V6-11: IPv6 TCP checksum for a 24-byte SYN-ACK (20B header + 4B MSS option). */
static __always_inline __sum16 xdp_tcp6_24b_csum(const struct in6_addr *saddr,
						 const struct in6_addr *daddr,
						 const void *tcph24)
{
	__u32 sum = 0;
	const __u16 *sa = (const __u16 *)saddr;
	const __u16 *da = (const __u16 *)daddr;
	const __u16 *tw = (const __u16 *)tcph24;

#pragma unroll
	for (int i = 0; i < 8; i++)
		sum += sa[i];
#pragma unroll
	for (int i = 0; i < 8; i++)
		sum += da[i];
	sum += bpf_htons(IPPROTO_TCP);
	sum += bpf_htons(24);
#pragma unroll
	for (int i = 0; i < 12; i++)
		sum += tw[i];

	sum = (sum & 0xffffu) + (sum >> 16);
	sum = (sum & 0xffffu) + (sum >> 16);
	return (__sum16)(~sum);
}

static __always_inline __sum16 xdp_tcp4_24b_csum(__be32 saddr, __be32 daddr,
						 const void *tcph)
{
	const __u16 *twords = (const __u16 *)tcph;
	__u32 sum = 0;

	sum += (__u16)(saddr & 0xffff);
	sum += (__u16)(saddr >> 16);
	sum += (__u16)(daddr & 0xffff);
	sum += (__u16)(daddr >> 16);
	sum += (__u16)bpf_htons(IPPROTO_TCP);
	sum += (__u16)bpf_htons(24);

#pragma unroll
	for (int i = 0; i < 12; i++)
		sum += twords[i];

	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	return (__sum16)(~sum);
}

static __always_inline bool xdp_rl_allow(void *map, const void *key,
					 __u32 miss_bucket,
					 __u64 now_ns,
					 const struct warden_xdp_cfg *pcfg)
{
	if (!pcfg || pcfg->rate_pps == 0 || pcfg->burst_pkts == 0)
		return true;

	__u32 rate = pcfg->rate_pps;
	if (rate > 10000000U)
		rate = 10000000U;
	__u32 burst = pcfg->burst_pkts;
	if (burst > 1000000U)
		burst = 1000000U;
	__u64 cap_q16 = ((__u64)burst) << 16;

	struct warden_xdp_rl_state *st = bpf_map_lookup_elem(map, key);
	if (!st) {
		/* W4-M01: 4096 per-CPU prefix miss buckets (/24 v4, /48 v6) raise
		 * spoofed-prefix saturation cost 16x over 256 buckets. */
		__u32 bucket = miss_bucket & 4095U;
		struct warden_xdp_miss_win *mw = bpf_map_lookup_elem(&xdp_rl_miss_window, &bucket);
		if (mw) {
			__u64 cur_win = now_ns >> 30;
			if (mw->window_sec != cur_win) {
				mw->window_sec = cur_win;
				mw->new_inserts = 1;
			} else {
				mw->new_inserts += 1;
				__u32 miss_cap = burst * 4U;
				if (miss_cap < 512U)
					miss_cap = 512U;
				if (mw->new_inserts > miss_cap)
					return false;
			}
		}
		struct warden_xdp_rl_state init = {
			.last_ns = now_ns,
			.tokens_q16 = cap_q16 >= (1ULL << 16) ? cap_q16 - (1ULL << 16) : 0,
			.blocked_pkts = 0,
			.total_pkts = 1,
		};
		bpf_map_update_elem(map, key, &init, BPF_ANY);
		return true;
	}

	__u64 dt_us = (now_ns > st->last_ns) ? ((now_ns - st->last_ns) / 1000ULL) : 0ULL;
	if (dt_us > 10000000ULL)
		dt_us = 10000000ULL;
	__u64 add_q16 = (dt_us * (((__u64)rate) << 16)) / 1000000ULL;
	__u64 tokens = st->tokens_q16 + add_q16;
	if (tokens > cap_q16)
		tokens = cap_q16;

	st->last_ns = now_ns;
	st->total_pkts += 1;
	if (tokens >= (1ULL << 16)) {
		st->tokens_q16 = tokens - (1ULL << 16);
		return true;
	}
	st->tokens_q16 = tokens;
	st->blocked_pkts += 1;
	return false;
}

SEC("xdp")
int warden_xdp_shield(struct xdp_md *ctx)
{
	__u32 mode = xdp_get_mode();
	if (mode == WARDEN_XDP_DISABLED)
		return XDP_PASS;

	xdp_stat_inc(WARDEN_XDP_STAT_RX_TOTAL);

	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);

	__u16 eth_proto = bpf_ntohs(eth->h_proto);
	__u32 l3_off = sizeof(*eth);

	/* SEC-06: Peel up to 4 stacked 802.1Q/802.1AD VLAN tags and drop
	 * excessively nested VLAN frames (>4 tags) rather than bypassing XDP. */
#pragma unroll
	for (int vlan_i = 0; vlan_i < 4; vlan_i++) {
		if (eth_proto == ETH_P_8021Q || eth_proto == ETH_P_8021AD) {
			struct warden_vlan_hdr *vh = (void *)(data + l3_off);
			if ((void *)(vh + 1) > data_end)
				return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);
			eth_proto = bpf_ntohs(vh->encap_proto);
			l3_off += sizeof(*vh);
		}
	}

	if (eth_proto == ETH_P_8021Q || eth_proto == ETH_P_8021AD || l3_off > 30) {
		return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);
	}

	__u64 now_ns = bpf_ktime_get_ns();
	__u32 cfg_key = 0;
	struct warden_xdp_cfg *pcfg = bpf_map_lookup_elem(&xdp_policy_cfg, &cfg_key);

	if (eth_proto == ETH_P_IP) {
		struct iphdr *iph = (void *)(data + l3_off);
		if ((void *)(iph + 1) > data_end)
			return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);

		__u32 ihl_bytes = ((__u32)iph->ihl) * 4;
		__u32 tot_len = bpf_ntohs(iph->tot_len);
		__u64 pkt_len = (__u64)(long)data_end - (__u64)(long)data;
		/* R33-T1-03: Count truncated IPv4 frames where l3_off + tot_len exceeds packet bytes. */
		if (iph->version != 4 || iph->ihl < 5 ||
		    tot_len < ihl_bytes || (__u64)l3_off + (__u64)tot_len > pkt_len)
			return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);

		/* WRD-03: Drop spoofed loopback source packets (127.0.0.0/8) arriving
		 * on any non-loopback interface (ifindex != 1) BEFORE the allowlist so
		 * attackers cannot bypass Land-attack, shun, rate-limit, and SYNPROXY. */
		if (ctx->ingress_ifindex != 1 &&
		    (iph->saddr & bpf_htonl(0xFF000000U)) == bpf_htonl(0x7F000000U))
			return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);

		/* RASA-065: Reject Land attack (saddr == daddr) BEFORE xdp_allow_v4
		 * so spoofed packets matching an allowlist entry cannot bypass DROP_MALFORMED. */
		if (iph->saddr == iph->daddr)
			return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);

		struct warden_xdp_lpm_v4_key lpm4 = { .prefixlen = 32 };
		__builtin_memcpy(lpm4.addr, &iph->saddr, 4);
		__u32 *allow4 = bpf_map_lookup_elem(&xdp_allow_v4, &lpm4);
		if (egress_containment_armed()) {
			if (allow4 && (*allow4 & WARDEN_XDP_ALLOW_CONTAINMENT_LIFELINE) != 0) {
				xdp_stat_inc(WARDEN_XDP_STAT_PASS_ALLOWLIST);
				return XDP_PASS;
			}
			return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_SHUN, mode);
		}
		if (allow4) {
			xdp_stat_inc(WARDEN_XDP_STAT_PASS_ALLOWLIST);
			return XDP_PASS;
		}

		if (xdp_shun_v4_match(&lpm4, now_ns))
			return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_SHUN, mode);

		__u32 src_ip = (__u32)iph->saddr;
		__u32 mb4 = (src_ip & 0x00FFFFFFU) * 2654435761U;
		if (!xdp_rl_allow(&xdp_rl_v4, &src_ip, mb4 >> 20, now_ns, pcfg))
			return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_RATELIMIT, mode);

		/* Stateless IPv4 TCP SYNPROXY via kernel-native socket lookup & syncookies (C-1):
		 *   1. Lookup TCP socket for `(saddr, daddr, sport, dport)`.
		 *   2. Any ESTABLISHED / SYN_RECV / TIME_WAIT socket (`state != BPF_TCP_LISTEN`)
		 *      bypasses SYNPROXY immediately (prevents dropping active connections).
		 *   3. On BPF_TCP_LISTEN: use `bpf_tcp_gen_syncookie()` / `bpf_tcp_check_syncookie()`
		 *      so cookies match the kernel's secret/MSS table and third-step ACKs are
		 *      reconstructed natively by Linux `net.ipv4.tcp_syncookies`. */
		/* FINDING-005 / P3-01: IPv4 TCP packets with IP options (ihl > 5) or
		 * initial-fragment MF=1 (offset == 0, MF != 0) cannot be handled by
		 * bpf_tcp_gen_syncookie. Drop them when targeting a BPF_TCP_LISTEN
		 * socket while SYNPROXY is armed so neither IP options nor fragmented
		 * SYNs can bypass SYNPROXY into the host TCP stack. */
		/* WRD-20: Drop non-initial IPv4 TCP fragments while SYNPROXY is armed
		 * so fragmented TCP probes cannot bypass SYNPROXY to the host stack. */
		if (xdp_synproxy_armed() && pcfg && iph->protocol == IPPROTO_TCP &&
		    ((iph->frag_off & bpf_htons(0x1FFF)) != 0))
			return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);

		if (xdp_synproxy_armed() && pcfg && iph->protocol == IPPROTO_TCP &&
		    ((iph->frag_off & bpf_htons(0x1FFF)) == 0) &&
		    (iph->ihl > 5 || (iph->frag_off & bpf_htons(0x2000)) != 0)) {
			struct tcphdr *opt_tcph = (void *)iph + ihl_bytes;
			if ((void *)(opt_tcph + 1) > data_end)
				return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);
			struct bpf_sock_tuple opt_tuple = {};
			opt_tuple.ipv4.saddr = iph->saddr;
			opt_tuple.ipv4.daddr = iph->daddr;
			opt_tuple.ipv4.sport = opt_tcph->source;
			opt_tuple.ipv4.dport = opt_tcph->dest;
			struct bpf_sock *opt_sk = bpf_sk_lookup_tcp(
				ctx, &opt_tuple, sizeof(opt_tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
			if (opt_sk) {
				__u32 opt_state = opt_sk->state;
				bpf_sk_release(opt_sk);
				if (opt_state == BPF_TCP_LISTEN)
					return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);
			}
		}

		/* RASA-065 / R33-T1-01: Enforce IPv4 TCP header length and illegal flag checks
		 * whenever XDP is active, including packets carrying IPv4 options (ihl > 5). */
		if (iph->protocol == IPPROTO_TCP && ihl_bytes >= 20u && ihl_bytes <= 60u &&
		    (iph->frag_off & bpf_htons(0x1FFF)) == 0) {
			struct tcphdr *tcph = (void *)(data + l3_off + ihl_bytes);
			if ((void *)(tcph + 1) > data_end)
				return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);
			__u32 th_len = ((__u32)tcph->doff) * 4u;
			/* R35-T1-02: Bound TCP header length against both packet buffer and IPv4 tot_len. */
			if (th_len < sizeof(*tcph) || th_len > 60u ||
			    tot_len < ihl_bytes + th_len ||
			    (void *)tcph + th_len > data_end)
				return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);
			/* WRD-19: Drop illegal TCP flag combinations (SYN+FIN, SYN+RST, NULL)
			 * so malformed probes cannot bypass XDP to the host stack. */
			if ((tcph->syn && tcph->fin) || (tcph->syn && tcph->rst) ||
			    (!tcph->syn && !tcph->ack && !tcph->rst && !tcph->fin &&
			     !tcph->psh && !tcph->urg))
				return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);

			if (xdp_synproxy_armed() && pcfg && iph->ihl == 5 && (iph->frag_off & bpf_htons(0x2000)) == 0) {

			struct bpf_sock_tuple tuple = {};
			tuple.ipv4.saddr = iph->saddr;
			tuple.ipv4.daddr = iph->daddr;
			tuple.ipv4.sport = tcph->source;
			tuple.ipv4.dport = tcph->dest;

			struct bpf_sock *sk = bpf_sk_lookup_tcp(
				ctx, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
			if (sk) {
				__u32 sk_state = sk->state;
				if (sk_state == BPF_TCP_LISTEN) {
					if (tcph->syn && !tcph->ack && !tcph->rst && !tcph->fin) {
						/* DEFECT-06: Check ARMED inside the SYN branch so SHADOW mode
						 * never falls through to the malformed-drop else branch. */
						if (mode != WARDEN_XDP_ARMED) {
							bpf_sk_release(sk);
						} else {
							/* H-08 (verifier): a variable th_len is accepted only when
							 * the packet range proved past tcph covers its maximum (60).
							 * Grow the frame to that bound, re-fetch the packet pointers,
							 * and re-prove 20 bytes for iph and 60 bytes for tcph. The
							 * SYN-ACK rewrite below truncates the frame again. */
							long need = (long)l3_off + (long)sizeof(*iph) + 60L -
								((long)data_end - (long)data);
							if (need > 0 && bpf_xdp_adjust_tail(ctx, (int)need) < 0) {
								bpf_sk_release(sk);
								xdp_stat_inc(WARDEN_XDP_STAT_PASS_NORMAL);
								return XDP_PASS;
							}
							data = (void *)(long)ctx->data;
							data_end = (void *)(long)ctx->data_end;
							struct iphdr *iph2 = (void *)(data + l3_off);
							struct tcphdr *tcph2 = (void *)(iph2 + 1);
							if ((void *)(iph2 + 1) > data_end ||
							    (void *)tcph2 + 60 > data_end) {
								bpf_sk_release(sk);
								return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);
							}
							/* Recompute the bounded length after adjust_tail so the
							 * verifier holds it in a register at the helper call. */
							__u32 th_len2 = ((__u32)tcph2->doff) * 4u;
							if (th_len2 < sizeof(*tcph2) || th_len2 > 60u) {
								bpf_sk_release(sk);
								return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);
							}
							__s64 cookie_mss = bpf_tcp_gen_syncookie(
								sk, iph2, sizeof(*iph2), tcph2, th_len2);
							bpf_sk_release(sk);
						if (cookie_mss >= 0) {
							__u32 cookie = (__u32)cookie_mss;
							/* WRD-20: Preserve upper 32-bit MSS returned by bpf_tcp_gen_syncookie. */
							__u16 mss = (__u16)((__u64)cookie_mss >> 32);
							if (mss < 536u)
								mss = 1460u;
							long pkt_len = (long)data_end - (long)data;
							long target_len = (long)l3_off + 44L;
							if (pkt_len != target_len) {
								int delta = (int)(target_len - pkt_len);
								if (bpf_xdp_adjust_tail(ctx, delta) < 0) {
									xdp_stat_inc(WARDEN_XDP_STAT_PASS_NORMAL);
									return XDP_PASS;
								}
								data = (void *)(long)ctx->data;
								data_end = (void *)(long)ctx->data_end;
							}
							if (data + l3_off + sizeof(struct iphdr) + sizeof(struct tcphdr) + 4 > data_end) {
								xdp_stat_inc(WARDEN_XDP_STAT_PASS_NORMAL);
								return XDP_PASS;
							}
							struct ethhdr *e2 = data;
							struct iphdr *ip2 = (void *)(data + l3_off);
							struct tcphdr *t2 = (void *)(ip2 + 1);
							__u8 *opt_mss = (__u8 *)(t2 + 1);

							__u8 mac_tmp[6];
							__builtin_memcpy(mac_tmp, e2->h_dest, 6);
							__builtin_memcpy(e2->h_dest, e2->h_source, 6);
							__builtin_memcpy(e2->h_source, mac_tmp, 6);

							__be32 orig_saddr = ip2->saddr;
							ip2->saddr = ip2->daddr;
							ip2->daddr = orig_saddr;
							ip2->tot_len = bpf_htons(44);
							ip2->id = 0;
							ip2->frag_off = bpf_htons(0x4000);
							ip2->ttl = 64;
							ip2->check = 0;
							ip2->check = xdp_ipv4_csum(ip2);

							__be16 orig_sport = t2->source;
							__u32 orig_seq = bpf_ntohl(t2->seq);
							t2->source = t2->dest;
							t2->dest = orig_sport;
							t2->seq = bpf_htonl(cookie);
							t2->ack_seq = bpf_htonl(orig_seq + 1U);
							t2->doff = 6;
							t2->res1 = 0;
							t2->fin = 0;
							t2->syn = 1;
							t2->rst = 0;
							t2->psh = 0;
							t2->ack = 1;
							t2->urg = 0;
							t2->ece = 0;
							t2->cwr = 0;
							t2->window = bpf_htons(65160);
							t2->urg_ptr = 0;
							opt_mss[0] = 2; /* TCPOPT_MSS */
							opt_mss[1] = 4; /* TCPOLEN_MSS */
							opt_mss[2] = (__u8)(mss >> 8);
							opt_mss[3] = (__u8)(mss & 0xffu);
							t2->check = 0;
							t2->check = xdp_tcp4_24b_csum(ip2->saddr, ip2->daddr, t2);

							xdp_stat_inc(WARDEN_XDP_STAT_TX_SYNACK);
							return XDP_TX;
						}
						}
					} else if (tcph->ack && !tcph->syn && !tcph->rst && !tcph->fin) {
						long c_res = bpf_tcp_check_syncookie(
							sk, iph, sizeof(*iph), tcph, sizeof(*tcph));
						bpf_sk_release(sk);
						if (c_res == 0) {
							xdp_stat_inc(WARDEN_XDP_STAT_SYN_COOKIE_OK);
						} else if ((pcfg->synproxy_flags & 1U) != 0U) {
							return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_BAD_COOKIE, mode);
						}
					} else {
						/* WRD-20: Drop all other unexpected flag combinations (ACK+FIN,
						 * ACK+RST, SYN+ACK, FIN, RST, Xmas) hitting a BPF_TCP_LISTEN
						 * socket while SYNPROXY is armed. */
						bpf_sk_release(sk);
						return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);
					}
			} else {
				bpf_sk_release(sk);
			}
		}
		}
		}

		xdp_stat_inc(WARDEN_XDP_STAT_PASS_NORMAL);
		return XDP_PASS;
	}

	if (eth_proto == ETH_P_IPV6) {
		struct ipv6hdr *ip6h = (void *)(data + l3_off);
		if ((void *)(ip6h + 1) > data_end)
			return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);

		__u64 pkt_len6 = (__u64)(long)data_end - (__u64)(long)data;
		__u32 payload_len6 = bpf_ntohs(ip6h->payload_len);
		/* R35-T1-02: Validate IPv6 payload_len against packet length. */
		if (ip6h->version != 6 ||
		    (__u64)l3_off + (__u64)sizeof(*ip6h) + (__u64)payload_len6 > pkt_len6)
			return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);

		/* WRD-03: Drop spoofed IPv6 loopback (::1) arriving on any non-loopback
		 * interface (ifindex != 1) BEFORE xdp_allow_v6 lookup. */
		struct warden_xdp_lpm_v6_key lpm6 = { .prefixlen = 128 };
		__builtin_memcpy(lpm6.addr, &ip6h->saddr, 16);
		if (ctx->ingress_ifindex != 1 &&
		    lpm6.addr[0] == 0 && lpm6.addr[1] == 0 && lpm6.addr[2] == 0 && lpm6.addr[3] == 0 &&
		    lpm6.addr[4] == 0 && lpm6.addr[5] == 0 && lpm6.addr[6] == 0 && lpm6.addr[7] == 0 &&
		    lpm6.addr[8] == 0 && lpm6.addr[9] == 0 && lpm6.addr[10] == 0 && lpm6.addr[11] == 0 &&
		    lpm6.addr[12] == 0 && lpm6.addr[13] == 0 && lpm6.addr[14] == 0 && lpm6.addr[15] == 1)
			return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);

		/* WARDEN-V6-11: Canonicalize IPv4-mapped IPv6 (::ffff:0:0/96) against
		 * loopback spoof guard, xdp_allow_v4, xdp_shun_v4, and xdp_rl_v4. */
		bool is_v4_mapped =
			lpm6.addr[0] == 0 && lpm6.addr[1] == 0 && lpm6.addr[2] == 0 && lpm6.addr[3] == 0 &&
			lpm6.addr[4] == 0 && lpm6.addr[5] == 0 && lpm6.addr[6] == 0 && lpm6.addr[7] == 0 &&
			lpm6.addr[8] == 0 && lpm6.addr[9] == 0 && lpm6.addr[10] == 0xff && lpm6.addr[11] == 0xff;
		if (xdp_ipv6_eq(&ip6h->saddr, &ip6h->daddr))
			return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);

		/* W8-L03: Handle IPv4-mapped IPv6 in a single mutually exclusive branch
		 * so it never falls through into double evaluation against xdp_shun_v6/xdp_rl_v6. */
		if (is_v4_mapped) {
			if (ctx->ingress_ifindex != 1 && lpm6.addr[12] == 127)
				return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);
			struct warden_xdp_lpm_v4_key mapped_lpm4 = { .prefixlen = 32 };
			__builtin_memcpy(mapped_lpm4.addr, &lpm6.addr[12], 4);
			__u32 *mallow4 = bpf_map_lookup_elem(&xdp_allow_v4, &mapped_lpm4);
			if (egress_containment_armed()) {
				if (mallow4 && (*mallow4 & WARDEN_XDP_ALLOW_CONTAINMENT_LIFELINE) != 0) {
					xdp_stat_inc(WARDEN_XDP_STAT_PASS_ALLOWLIST);
					return XDP_PASS;
				}
				return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_SHUN, mode);
			}
			if (mallow4) {
				xdp_stat_inc(WARDEN_XDP_STAT_PASS_ALLOWLIST);
				return XDP_PASS;
			}
			if (xdp_shun_v4_match(&mapped_lpm4, now_ns))
				return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_SHUN, mode);
			__u32 mrl4_key = 0;
			__builtin_memcpy(&mrl4_key, &lpm6.addr[12], 4);
			__u32 mbm4 = (mrl4_key & 0x00FFFFFFU) * 2654435761U;
			if (!xdp_rl_allow(&xdp_rl_v4, &mrl4_key, mbm4 >> 20, now_ns, pcfg))
				return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_RATELIMIT, mode);
		} else {
			__u32 *allow6 = bpf_map_lookup_elem(&xdp_allow_v6, &lpm6);
			if (egress_containment_armed()) {
				if (allow6 && (*allow6 & WARDEN_XDP_ALLOW_CONTAINMENT_LIFELINE) != 0) {
					xdp_stat_inc(WARDEN_XDP_STAT_PASS_ALLOWLIST);
					return XDP_PASS;
				}
				return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_SHUN, mode);
			}
			if (allow6) {
				xdp_stat_inc(WARDEN_XDP_STAT_PASS_ALLOWLIST);
				return XDP_PASS;
			}

			if (xdp_shun_v6_match(&lpm6, now_ns))
				return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_SHUN, mode);

			/* RASA-035: Aggregate IPv6 rate limiting per /64 prefix so host-ID
			 * rotation within a /64 cannot obtain fresh bursts or thrash xdp_rl_v6. */
			struct warden_xdp_v6_addr rl6_key = {};
			__builtin_memcpy(rl6_key.addr, &ip6h->saddr, 8);
			__u32 w0 = 0, w1 = 0;
			__builtin_memcpy(&w0, rl6_key.addr, 4);
			__builtin_memcpy(&w1, rl6_key.addr + 4, 4);
			__u32 mb6 = (w0 ^ (w1 * 2246822519U)) * 2654435761U;
			if (!xdp_rl_allow(&xdp_rl_v6, &rl6_key, mb6 >> 20, now_ns, pcfg))
				return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_RATELIMIT, mode);
		}

		/* WARDEN-V6-11: Bounded IPv6 extension-header walk + malformed TCP flag
		 * filtering + IPv6 stateless SYNPROXY parity with IPv4. */
		__u8 nexthdr = ip6h->nexthdr;
		__u32 l4_off = l3_off + sizeof(struct ipv6hdr);
		bool non_initial_frag = false;
		bool ext_seen = false;
#pragma unroll
		for (int i = 0; i < 4; i++) {
			if (nexthdr == 0u || nexthdr == 43u ||
			    nexthdr == 60u) {
				ext_seen = true;
				__u8 *eh = (void *)(data + l4_off);
				if ((void *)(eh + 8) > data_end)
					return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);
				nexthdr = eh[0];
				l4_off += ((__u32)eh[1] + 1u) * 8u;
			} else if (nexthdr == 44u) {
				ext_seen = true;
				__u8 *fh = (void *)(data + l4_off);
				if ((void *)(fh + 8) > data_end)
					return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);
				__u16 frag_off = (((__u16)fh[2]) << 8) | (__u16)fh[3];
				if ((frag_off & 0xfff8u) != 0u) {
					non_initial_frag = true;
					break;
				}
				nexthdr = fh[0];
				l4_off += 8u;
			} else if (nexthdr == 51u) {
				ext_seen = true;
				__u8 *ah = (void *)(data + l4_off);
				if ((void *)(ah + 8) > data_end)
					return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);
				nexthdr = ah[0];
				l4_off += ((__u32)ah[1] + 2u) * 4u;
			} else {
				break;
			}
		}
		if (!non_initial_frag &&
		    (nexthdr == 0u || nexthdr == 43u ||
		     nexthdr == 60u || nexthdr == 44u ||
		     nexthdr == 51u))
			return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);

		/* W8-H01: Under armed IPv6 SYNPROXY, fail closed on non-initial fragments
		 * or TCP packets pushed beyond the 128B extension-header window. */
		if (xdp_synproxy_armed() && pcfg &&
		    (non_initial_frag || (nexthdr == IPPROTO_TCP && (ext_seen || l4_off > 128u))))
			return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);

		/* R33-T1-02: Drop IPv6 TCP pushed past the 128B extension-header window
		 * whenever XDP is active so chained extension headers cannot bypass TCP checks. */
		if (!non_initial_frag && nexthdr == IPPROTO_TCP && l4_off > 128u)
			return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);

		if (!non_initial_frag && nexthdr == IPPROTO_TCP && l4_off <= 128u) {
			struct tcphdr *tcph = (void *)(data + l4_off);
			if ((void *)(tcph + 1) > data_end)
				return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);
			__u32 th_len = ((__u32)tcph->doff) * 4u;
			if (th_len < sizeof(*tcph) || th_len > 60u ||
			    (void *)tcph + th_len > data_end)
				return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);
			if ((tcph->syn && tcph->fin) || (tcph->syn && tcph->rst) ||
			    (!tcph->syn && !tcph->ack && !tcph->rst && !tcph->fin &&
			     !tcph->psh && !tcph->urg))
				return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);

			/* W8-H01: Guard pcfg != NULL and gate on xdp_synproxy_armed(), keeping
			 * synproxy_flags & 1U strictly for strict_ack cookie enforcement. */
			if (!ext_seen && xdp_synproxy_armed() && pcfg) {
				struct bpf_sock_tuple tuple = {};
				__builtin_memcpy(tuple.ipv6.saddr, &ip6h->saddr, 16);
				__builtin_memcpy(tuple.ipv6.daddr, &ip6h->daddr, 16);
				tuple.ipv6.sport = tcph->source;
				tuple.ipv6.dport = tcph->dest;

				struct bpf_sock *sk = bpf_sk_lookup_tcp(
					ctx, &tuple, sizeof(tuple.ipv6), BPF_F_CURRENT_NETNS, 0);
				if (sk) {
					__u32 sk_state = sk->state;
					if (sk_state == BPF_TCP_LISTEN) {
						if (tcph->syn && !tcph->ack && !tcph->rst && !tcph->fin) {
							if (mode != WARDEN_XDP_ARMED) {
								bpf_sk_release(sk);
							} else {
								/* H-08 (verifier): see the IPv4 branch: grow the frame so
								 * the proved range past tcph covers a variable th_len. */
								long need = (long)l4_off + 60L -
									((long)data_end - (long)data);
								if (need > 0 && bpf_xdp_adjust_tail(ctx, (int)need) < 0) {
									bpf_sk_release(sk);
									xdp_stat_inc(WARDEN_XDP_STAT_PASS_NORMAL);
									return XDP_PASS;
								}
								data = (void *)(long)ctx->data;
								data_end = (void *)(long)ctx->data_end;
								struct ipv6hdr *ip6h2 = (void *)(data + l3_off);
								struct tcphdr *tcph2 = (void *)(data + l4_off);
								if ((void *)(ip6h2 + 1) > data_end ||
								    (void *)tcph2 + 60 > data_end) {
									bpf_sk_release(sk);
									return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);
								}
								/* Recompute the bounded length after adjust_tail so the
								 * verifier holds it in a register at the helper call. */
								__u32 th_len2 = ((__u32)tcph2->doff) * 4u;
								if (th_len2 < sizeof(*tcph2) || th_len2 > 60u) {
									bpf_sk_release(sk);
									return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);
								}
								__s64 cookie_mss = bpf_tcp_gen_syncookie(
									sk, ip6h2, sizeof(*ip6h2), tcph2, th_len2);
								bpf_sk_release(sk);
								if (cookie_mss >= 0) {
									__u32 cookie = (__u32)cookie_mss;
									__u16 mss = (__u16)((__u64)cookie_mss >> 32);
									if (mss < 536u)
										mss = 1440u;
									long pkt_len = (long)data_end - (long)data;
									long target_len = (long)l3_off + (long)sizeof(struct ipv6hdr) + 24L;
									if (pkt_len != target_len) {
										int delta = (int)(target_len - pkt_len);
										if (bpf_xdp_adjust_tail(ctx, delta) < 0) {
											xdp_stat_inc(WARDEN_XDP_STAT_PASS_NORMAL);
											return XDP_PASS;
										}
										data = (void *)(long)ctx->data;
										data_end = (void *)(long)ctx->data_end;
									}
									if (data + l3_off + sizeof(struct ipv6hdr) + sizeof(struct tcphdr) + 4 > data_end) {
										xdp_stat_inc(WARDEN_XDP_STAT_PASS_NORMAL);
										return XDP_PASS;
									}
									struct ethhdr *e2 = data;
									struct ipv6hdr *ip6_2 = (void *)(data + l3_off);
									struct tcphdr *t2 = (void *)(ip6_2 + 1);
									__u8 *opt_mss = (__u8 *)(t2 + 1);

									__u8 mac_tmp[6];
									__builtin_memcpy(mac_tmp, e2->h_dest, 6);
									__builtin_memcpy(e2->h_dest, e2->h_source, 6);
									__builtin_memcpy(e2->h_source, mac_tmp, 6);

									struct in6_addr orig_s6 = ip6_2->saddr;
									ip6_2->saddr = ip6_2->daddr;
									ip6_2->daddr = orig_s6;
									ip6_2->payload_len = bpf_htons(24);
									ip6_2->nexthdr = IPPROTO_TCP;
									ip6_2->hop_limit = 64;

									__be16 orig_sport = t2->source;
									__u32 orig_seq = bpf_ntohl(t2->seq);
									t2->source = t2->dest;
									t2->dest = orig_sport;
									t2->seq = bpf_htonl(cookie);
									t2->ack_seq = bpf_htonl(orig_seq + 1U);
									t2->doff = 6;
									t2->res1 = 0;
									t2->fin = 0;
									t2->syn = 1;
									t2->rst = 0;
									t2->psh = 0;
									t2->ack = 1;
									t2->urg = 0;
									t2->ece = 0;
									t2->cwr = 0;
									t2->window = bpf_htons(65160);
									t2->urg_ptr = 0;
									opt_mss[0] = 2;
									opt_mss[1] = 4;
									opt_mss[2] = (__u8)(mss >> 8);
									opt_mss[3] = (__u8)(mss & 0xffu);
									t2->check = 0;
									t2->check = xdp_tcp6_24b_csum(&ip6_2->saddr, &ip6_2->daddr, t2);

									xdp_stat_inc(WARDEN_XDP_STAT_TX_SYNACK);
									return XDP_TX;
								}
							}
						} else if (tcph->ack && !tcph->syn && !tcph->rst && !tcph->fin) {
							long c_res = bpf_tcp_check_syncookie(
								sk, ip6h, sizeof(*ip6h), tcph, sizeof(*tcph));
							bpf_sk_release(sk);
							if (c_res == 0) {
								xdp_stat_inc(WARDEN_XDP_STAT_SYN_COOKIE_OK);
							} else if ((pcfg->synproxy_flags & 1U) != 0U) {
								return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_BAD_COOKIE, mode);
							}
						} else {
							bpf_sk_release(sk);
							return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_MALFORMED, mode);
						}
					} else {
						bpf_sk_release(sk);
					}
				}
			}
		}

		xdp_stat_inc(WARDEN_XDP_STAT_PASS_NORMAL);
		return XDP_PASS;
	}

	if (egress_containment_armed() && eth_proto != ETH_P_ARP)
		return xdp_verdict_drop(WARDEN_XDP_STAT_DROP_SHUN, mode);

	xdp_stat_inc(WARDEN_XDP_STAT_PASS_NORMAL);
	return XDP_PASS;
}


/* ── Stage 4 APT Sensor: io_uring ring creation (`tp/io_uring/io_uring_create`) ──
 * Modern Linux APTs use io_uring to submit async file/socket operations via
 * kernel worker threads (iou-wrk-*), bypassing synchronous syscall monitors.
 * Hooking ring creation (once per io_uring_setup, NOT per I/O) has zero
 * hot-path overhead while exposing unexpected shells/scripts creating rings. */
SEC("tp/io_uring/io_uring_create")
int handle_io_uring_create(struct trace_event_raw_io_uring_create *ctx)
{
	if (!sensor_emitting(CFG_BPF_EMIT))
		return 0;

	struct warden_event *e = warden_reserve_event(WARDEN_BPFLOAD);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = WARDEN_BPFLOAD;
	fill_actor(e);
	fill_exe_inode(e, false);
	e->aux = (__u32)BPF_CORE_READ(ctx, sq_entries);
	e->aux2 = (__u32)BPF_CORE_READ(ctx, flags);
	__builtin_memcpy(e->filename, "io_uring_create", 16);
	count_submit(WARDEN_BPFLOAD);
	bpf_ringbuf_submit(e, 0);
	return 0;
}
