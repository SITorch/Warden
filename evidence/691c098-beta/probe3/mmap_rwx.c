#include <sys/mman.h>
#include <stdio.h>
#include <unistd.h>
int main(void) {
    void *p = mmap(NULL, 4096, PROT_READ|PROT_WRITE|PROT_EXEC, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { perror("mmap"); return 2; }
    *(volatile unsigned char *)p = 0x90;
    usleep(500000);
    return 0;
}
