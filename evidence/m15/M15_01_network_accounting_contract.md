# M15.1 — Network-accounting contract (source and kernel research)

Date: 2026-11-23. Repository state: working tree at `8c813d59…`, all pre-existing
M00–M14 work preserved. This file records the semantics M15 will implement before
any accounting code is changed.

## Authoritative kernel behaviour

Linux v6.12 `net/ipv4/udp.c` and `net/ipv6/udp.c` compute

```c
ulen = udp_skb_len(skb);
copied = len;
if (copied > ulen - off)
        copied = ulen - off;
else if (copied < ulen)
        msg->msg_flags |= MSG_TRUNC;
...
err = copied;
if (flags & MSG_TRUNC)
        err = ulen;
```

at the end of `udp_recvmsg()` / `udpv6_recvmsg()`. Consequently the current BPF
rule `ret > 0 ? ret : 0` charges the *original datagram length* when a caller
uses `MSG_TRUNC` with a smaller buffer. That is not bytes copied to userspace
and is the concrete M15 accounting defect.

The target kernel's BTF prototypes were captured on `debian13`
(`6.12.107+deb13-amd64`):

| hook | BTF func proto | parameters |
|---|---|---|
| `udp_recvmsg`, `udpv6_recvmsg` | shared `FUNC_PROTO 86927` | `sk, msg, len, flags, addr_len` (5) |
| `udp_sendmsg`, `udpv6_sendmsg` | shared `FUNC_PROTO 86946` | `sk, msg, len` (3) |

The host kernel BTF (`7.0.0-15-generic`) has the same parameter shapes
(`64487` recvmsg/5 and `71781` sendmsg/3), so a compatibility check that pins
argument count and pointee kinds is portable across both lab and host.

## Exact successful/failed-byte rules after M15

| hook | successful bytes | failed bytes | op counted |
|---|---|---|---|
| `fexit/tcp_sendmsg` | `ret > 0 ? ret : 0`; bytes queued by the kernel | `0` for `ret <= 0` | every fexit invocation |
| `fexit/tcp_cleanup_rbuf` | `copied > 0 ? copied : 0` | `0` for `copied <= 0` | every fexit invocation |
| `fexit/udp_sendmsg` | `ret > 0 ? ret : 0` | `0` for `ret <= 0` | every fexit invocation |
| `fexit/udp_recvmsg` | `ret > 0 ? min(ret, len) : 0` | `0` for `ret <= 0` | every fexit invocation |
| `fexit/udpv6_sendmsg` | `ret > 0 ? ret : 0` | `0` for `ret <= 0` | every fexit invocation |
| `fexit/udpv6_recvmsg` | `ret > 0 ? min(ret, len) : 0` | `0` for `ret <= 0` | every fexit invocation |

The cap is applied to every positive UDP receive return, not only when
`MSG_TRUNC` is visible in `flags`. This is deliberate: on kernels where the
same length-returning convention is reached by another flag path, the invariant
we need is "`bytes_in` never exceeds the caller's buffer". `MSG_PEEK` remains
counted because the copy into userspace really happened; a peeked datagram read
twice is two copies and two operations, as measured in §23 of LIVE_VALIDATION.

Zero-length operations count as operations with zero bytes. Errors count as
operations with zero bytes. This keeps `ops` a denominator for completed fexit
invocations rather than a successful-only counter.

Attribution remains `bpf_get_current_cgroup_id()` at the fexit. No per-flow or
per-pid key is introduced; the existing identity argument is unchanged.

## Observability separation

- `net_volume_stats[0]` — refused new-cgroup inserts.
- `net_volume_stats[1]` — successful bumps.
- `net_volume_stats[2..8)` — lifetime invocation count for each of the six
  programs, incremented before the emit gate and before the map-full check.

That order matters: a disabled gate or a full map must not make an attached
hook look silent. Invocation counters answer "did this probe run", bumps answer
"did a byte total change", and neither answers "was the wire traffic complete".

## Family-path wording

`udpv6_recvmsg` can serve IPv4-mapped sockets and checks `skb->protocol` to
decide how to parse the header. Without a new observation point that can see
the skb protocol at the same hook, the honest claim for the two `udpv6_*`
programs is **IPv6-socket-path accounting**, not pure IPv6 wire traffic. The
source comments, coverage line, runbook and final report will use that wording.

## Status boundaries

Source implementation is `SOURCE_IMPLEMENTED`, not `ATTACHED` or
`FUNCTIONALLY_VALIDATED`. The needed evidence is a target-kernel build, a
verifier accept, a link/attach record, and controlled traffic that produces the
predicted per-hook invocation and byte deltas. HTTP 2xx from SENTINEL will be
recorded separately from stored-event verification.
