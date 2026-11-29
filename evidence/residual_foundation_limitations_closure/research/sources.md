# Authoritative Source Research

Access date for every URL below: **2026-11-29**. All conclusions are limited to
behavior WARDEN can actually observe from its own process, its own state and the
kernel interfaces it calls. Nothing here is used to claim kernel qualification,
live qualification, production readiness or enforcement authority.

| # | URL | Title | Section used | Conclusion mapped to WARDEN |
|---|-----|-------|--------------|-----------------------------|
| S1 | https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html | `proc_pid_stat(5) — Linux manual page` (man-pages 6.19) | DESCRIPTION, field (22) `starttime` | `/proc/<pid>/stat` field 22 is "the time the process started after system boot", in clock ticks; fields may be displayed as `0` when a ptrace credentials check denies access. This is exactly why WARDEN stores a *measured* start-time anchor per evidence record, never substitutes `0`, and keeps unresolved anchors as `None` (RIC-001/002/009). |
| S2 | https://man7.org/linux/man-pages/man2/pidfd_open.2.html | `pidfd_open(2) — Linux manual page` (man-pages 6.19) | DESCRIPTION, ERRORS, NOTES ("Use cases for PID file descriptors") | A pidfd refers to a task and `pidfd_send_signal(2)` signals the task the handle names; `ESRCH` means the pid does not exist. A bare pid can be recycled, so Phase 7 refuses the unanchored `kill(2)` fallback when no pidfd and no measured anchor exist, and reports `not-applied` rather than guessing (RIC-010). |
| S3 | https://man7.org/linux/man-pages/man5/proc.5.html | `proc(5) — Linux manual page` (man-pages 6.19) | `hidepid= n`, values 1 and 2 | `hidepid=1` hides sensitive files of other users; `hidepid=2` makes other users' `/proc/<pid>` directories invisible. WARDEN therefore distinguishes `ENOENT` (confirmed absence) from unreadable `/proc` (`UNKNOWN`/`Unverifiable`), and does not infer a clean identity from a hidden target. |
| S4 | https://man7.org/linux/man-pages/man2/open.2.html | `open(2) — Linux manual page` (man-pages 6.19) | `O_NOFOLLOW`, `O_EXCL` | `O_NOFOLLOW` fails with `ELOOP` when the final component is a symlink; `O_EXCL` with `O_CREAT` provides exclusive creation. WARDEN's trusted openers refuse final-component symlinks and its temp names are created exclusively; an `EEXIST` temp is never unlinked (RIC-003/005). |
| S5 | https://man7.org/linux/man-pages/man2/fsync.2.html | `fsync(2) — Linux manual page` (man-pages 6.19) | DESCRIPTION | `fsync()` flushes file data and associated metadata, but "does not necessarily ensure that the entry in the directory containing the file has reached disk". That is why Phase 2 syncs the parent directory after `renameat()` and reports `PublishedUnconfirmed` (success with a caveat) if that directory sync fails — never a blind replay of published bytes (RIC-004). |
| S6 | https://man7.org/linux/man-pages/man3/getaddrinfo.3.html | `getaddrinfo(3) — Linux manual page` (man-pages 6.19) | DESCRIPTION, RETURN VALUE (`EAI_AGAIN`, `EAI_NONAME`), ATTRIBUTES | The resolver API takes no timeout parameter and returns explicit temporary-failure/no-name codes. Phase 7 therefore puts the OS lookup on a bounded worker, waits only the remaining attempt budget, caps inflight lookups at 2, and records timeout/failure/saturation explicitly instead of caching a clean address. |
| S7 | https://www.rfc-editor.org/rfc/rfc9112.html#section-2.2 | RFC 9112: HTTP/1.1 (IETF STD 99, June 2022) | §2.2 Message Parsing; §3.2 Request Target; §11.2 Request Smuggling | HTTP/1.1 delimits fields with CRLF and a recipient may recognize a bare LF; whitespace/bare CR in a request target can enable request smuggling. WARDEN refuses CR/LF/NUL/DEL/control bytes and spaces in every config-derived request-head value, names only field and offset in errors, and sends an unsafe head as `Attempt::Refused`. |
| S8 | https://docs.kernel.org/userspace-api/ebpf/syscall.html | `eBPF Syscall — The Linux Kernel documentation` (kernel docs) | `BPF_PROG_GET_NEXT_ID`, `BPF_LINK_GET_NEXT_ID` | The kernel exposes monotonic id walks for loaded programs and links and returns `ENOENT` when no higher id remains. WARDEN uses ids as identity, scopes links to its own program ids, treats a walk error/truncation as `UNKNOWN`, and treats a seen unexpected Warden id as measured `DRIFT`. The walk is read-only; no reattach/unload is performed (RIC-008). |
| S9 | https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html | `systemd.exec(5)` | `AmbientCapabilities=`, `CapabilityBoundingSet=` | These directives define the ambient/bounding capability sets of the executed unit. WARDEN's unit grants `CAP_BPF CAP_PERFMON CAP_SYS_PTRACE CAP_KILL CAP_SYS_ADMIN` in both; Phase 7 added no capability, socket family, unit path or syscall, and left the resource ceilings unchanged. |

## Pinned local artifact (not a URL)

- `$CARGO_HOME/registry/src/github.com-25cdd57fae9f0462/aya-0.13.1/src/programs/mod.rs:1041–1044`:
  `loaded_links()` is public but marked `#[doc(hidden)]` with a TODO for aya
  issue 645. This is the authoritative pinned-dependency source for the
  RIC-008 link-enumeration limitation; no dependency or lockfile change was
  made to work around it.

## Mapping rule

For each source above, only the *observable* consequence was adopted: what
WARDEN can measure from its own `/proc` reads, its own descriptors and state,
the kernel's id walks, and the bytes it writes on its own socket. No source was
used to assert what another process, another host, or an untested kernel
version will do.
