/*
 * Throwaway helpers for the Warden signal/ptrace class sweep (stage 12).
 * Nothing here ships; it exists so the measurements in EVALUATION-AND-FIXES.md
 * rest on a target whose behaviour is known instead of on a hand-wave.
 *
 *   s12guard ignore   — survives every catchable signal, so a signal sent to it
 *                       cannot destroy the target before the next step measures it.
 *   s12guard naive    — installs nothing; what kills it is the kernel's own
 *                       default disposition, which is the table being verified.
 *   s12guard dfl      — resets every catchable signal back to SIG_DFL before it
 *                       pauses. Needed because bash gives its background children
 *                       SIG_IGN for INT/QUIT and (non-interactive) TSTP/TTIN/TTOU,
 *                       so `naive` measures the shell's inherited disposition, not
 *                       the kernel's.
 *   s12ptr attach     — PTRACE_SEIZE, i.e. PTRACE_MODE_ATTACH.
 *   s12ptr read       — reads /proc/<pid>/environ, i.e. PTRACE_MODE_READ.
 *
 * Build: clang -O0 -o /tmp/s12guard /tmp/s12helpers.c && cp /tmp/s12guard /tmp/s12naive
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void ignore_everything(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    for (int s = 1; s < 65; s++) {
        if (s == SIGKILL || s == SIGSTOP)
            continue; /* the kernel will not let anyone catch these */
        sigaction(s, &sa, NULL);
    }
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "naive";

    if (strcmp(mode, "ignore") == 0) {
        ignore_everything();
        for (;;) {
            pause();
        }
        return 0;
    }
    if (strcmp(mode, "naive") == 0) {
        /* No handler at all: the kernel decides whether this process dies. */
        for (;;) {
            pause();
        }
        return 0;
    }
    if (strcmp(mode, "dfl") == 0) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = SIG_DFL;
        sigemptyset(&sa.sa_mask);
        for (int s = 1; s < 65; s++) {
            if (s == SIGKILL || s == SIGSTOP)
                continue;
            sigaction(s, &sa, NULL);
        }
        for (;;) {
            pause();
        }
        return 0;
    }
    if (strcmp(mode, "self") == 0) {
        /* Aim a signal at this process from this process: actor == target, SI_TKILL.
         * The one shape that proves a *death* rather than a takedown. */
        int sig = argc > 2 ? atoi(argv[2]) : 15;
        for (int s = 1; s < 65; s++)
            if (s != SIGKILL && s != SIGSTOP)
                signal(s, SIG_IGN);
        signal(sig, SIG_DFL);
        kill(getpid(), sig);
        for (;;) {
            pause();
        }
        return 0;
    }
    if (argc < 3) {
        fprintf(stderr, "usage: s12ptr attach|read <pid>\n");
        return 2;
    }
    pid_t target = (pid_t)strtol(argv[2], NULL, 10);

    if (strcmp(mode, "attach") == 0) {
        long r = ptrace(PTRACE_SEIZE, target, NULL, NULL);
        printf("seize %d: %s\n", (int)target, r == 0 ? "ok" : strerror(errno));
        if (r == 0)
            ptrace(PTRACE_DETACH, target, NULL, NULL);
        return r == 0 ? 0 : 1;
    }
    if (strcmp(mode, "read") == 0) {
        char path[64];
        snprintf(path, sizeof(path), "/proc/%d/environ", (int)target);
        int fd = open(path, O_RDONLY);
        if (fd < 0) {
            printf("read %s: %s\n", path, strerror(errno));
            return 1;
        }
        char buf[16];
        ssize_t n = read(fd, buf, sizeof(buf));
        close(fd);
        printf("read %s: %zd byte(s)\n", path, n);
        return 0;
    }
    fprintf(stderr, "unknown mode %s\n", mode);
    return 2;
}
