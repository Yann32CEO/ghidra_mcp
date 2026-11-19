#include <stdio.h>
#include <string.h>
#include <unistd.h>

unsigned char input_bytes[8];
__attribute__((noinline)) void checkpoint(void) { __asm__ volatile("nop"); }
int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "loop") == 0) {
        for (;;) { __asm__ volatile("nop"); }
    }
    unsigned int got = 0;
    while (got < sizeof input_bytes) {
        ssize_t n = read(0, input_bytes + got, sizeof input_bytes - got);
        if (n <= 0) return 3;
        got += n;
    }
    checkpoint();
    write(1, input_bytes, sizeof input_bytes);
    if (argc > 1) write(2, argv[1], strlen(argv[1]));
    return 7;
}
