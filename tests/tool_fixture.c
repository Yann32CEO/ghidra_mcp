#include <stdint.h>
#include <string.h>

volatile uint8_t mcp_type_fixture[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
volatile uint8_t mcp_patch_fixture[4] = {0xde, 0xad, 0xbe, 0xef};
/* Ghidra's ASCII string analyzer stops at the first non-ASCII byte. */
const char mcp_utf8_fixture[] = "MCP UTF-8 caf\xc3\xa9 fixture";

__attribute__((noinline)) int leaf(int value) {
    return value + 7;
}

__attribute__((noinline)) int middle(int value) {
    return leaf(value) ^ 0x41;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "test") == 0) return middle(mcp_type_fixture[0]);
    return mcp_patch_fixture[0] + mcp_utf8_fixture[argc];
}

void unresolved_jump(void *target) {
    goto *target;
}
