#define _GNU_SOURCE
#include <errno.h>
#include <grp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int main(void) {
    signal(SIGTERM, SIG_IGN);
    signal(SIGINT, SIG_IGN);
    signal(SIGQUIT, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    if (setgroups(0, NULL) != 0) { perror("setgroups"); return 2; }
    if (setgid(65534) != 0) { perror("setgid"); return 2; }
    if (setuid(65534) != 0) { perror("setuid"); return 2; }
    printf("victim ready uid=%d pid=%d\n", (int)getuid(), (int)getpid());
    fflush(stdout);
    for (;;) pause();
    return 0;
}
