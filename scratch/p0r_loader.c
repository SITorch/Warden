/* Stage 13 live witness: a BPF loader whose shape is the W2K-29 residual exactly.
 *
 * It (1) gives itself a comm that the config allowlists, (2) loads one
 * implant-capable program, and (3) exits. The exit is the point: Warden's userspace
 * enriches the record some milliseconds after the ring buffer hands it over, and by
 * then `/proc/<pid>/exe` is gone, so the only identity the OLD code had left was the
 * name this process picked for itself with prctl(). With the kernel-side stamp
 * (fill_exe_inode) the record carries the (dev, ino) of the file that actually ran,
 * taken inside the hook where the task is alive by construction.
 *
 * `zombie_secs` > 0 makes this process FORK: the child performs the load and
 * `_exit`s, the parent sleeps without ever calling wait(). The child therefore sits
 * in the pid table as a zombie, which is the deterministic form of "the loader was
 * gone before userspace enriched the record" — exit_mm() drops `mm->exe_file` on the
 * way out, so `readlink("/proc/<pid>/exe")` answers ENOENT for a pid that is still
 * occupied. Without that, "did the agent read /proc before or after the exit" is a
 * race, and a race is not evidence either way.
 *
 *   ./p0r_loader [comm] [zombie_secs]   -> loads one kprobe-type program
 *
 * Nothing here is malicious: the program is `mov r0,0; exit`, it is never attached to
 * anything, and it is destroyed when its loader exits.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <syscall.h>
#include <linux/bpf.h>
#include <sys/prctl.h>

static long do_bpf(int cmd, union bpf_attr *attr, size_t size)
{
	return syscall(SYS_bpf, cmd, attr, size);
}

int main(int argc, char **argv)
{
	const char *comm = argc > 1 ? argv[1] : "p0r_loader";
	long zombie = argc > 2 ? strtol(argv[2], NULL, 10) : 0;

	if (zombie > 0) {
		/* The parent never waits, so the child stays a zombie: its pid is
		 * occupied (pidfd_open succeeds) while its mm is gone
		 * (/proc/<pid>/exe is ENOENT). That is the deterministic shape of
		 * "the loader exited before userspace enriched the record". */
		pid_t child = fork();
		if (child < 0) {
			perror("fork");
			return 1;
		}
		if (child > 0) {
			printf("parent pid=%d child=%d holds=%ld\n", (int)getpid(), (int)child, zombie);
			fflush(stdout);
			sleep((unsigned)zombie);
			_exit(0);
		}
	}

	/* BPF_F_ALLOW_OVERRIDE etc. are irrelevant: the program is loaded and dropped. */
	static struct bpf_insn insns[2] = {
		{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = 0, .src_reg = 0, .off = 0,
		  .imm = 0 },
		{ .code = BPF_JMP | BPF_EXIT, .dst_reg = 0, .src_reg = 0, .off = 0, .imm = 0 },
	};
	union bpf_attr attr;
	memset(&attr, 0, sizeof(attr));
	attr.prog_type = BPF_PROG_TYPE_KPROBE; /* 2 — on the default watch list */
	attr.insn_cnt = 2;
	attr.insns = (unsigned long)(unsigned long)insns;
	attr.license = (unsigned long)(unsigned long)"GPL";

	prctl(PR_SET_NAME, comm, 0UL, 0UL, 0UL);

	long fd = do_bpf(BPF_PROG_LOAD, &attr, sizeof(attr));
	if (fd < 0) {
		perror("bpf(BPF_PROG_LOAD)");
		return 1;
	}
	printf("pid=%d comm=%s loaded prog fd=%ld\n", (int)getpid(), comm, fd);
	fflush(stdout);
	_exit(0); /* no exit handlers, no /proc window left behind */
}
