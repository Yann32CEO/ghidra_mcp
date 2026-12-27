#include <stdint.h>
#include <string.h>

volatile uint8_t mcp_type_fixture[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
volatile uint8_t mcp_patch_fixture[4] = {0xde, 0xad, 0xbe, 0xef};
/* Ghidra's ASCII string analyzer stops at the first non-ASCII byte. */
const char mcp_utf8_fixture[] = "MCP UTF-8 caf\xc3\xa9 fixture";
/* A 5120-character run with a marker past the 4096 characters search_strings returns. */
#define MCP_X16 "................"
#define MCP_X256 MCP_X16 MCP_X16 MCP_X16 MCP_X16 MCP_X16 MCP_X16 MCP_X16 MCP_X16 \
    MCP_X16 MCP_X16 MCP_X16 MCP_X16 MCP_X16 MCP_X16 MCP_X16 MCP_X16
#define MCP_X1280 MCP_X256 MCP_X256 MCP_X256 MCP_X256 MCP_X256
const char mcp_long_fixture[] = MCP_X1280 MCP_X1280 MCP_X1280 MCP_X1280 "MCP_TAIL_MARKER";

__attribute__((noinline)) int leaf(int value) {
    return value + 7;
}

__attribute__((noinline)) int middle(int value) {
    return leaf(value) ^ 0x41;
}

/* A second symbol at the same address: renaming to it is a duplicate. */
int alias_target(int value) { return value ^ 0x55; }
extern int alias_twin(int value) __attribute__((alias("alias_target")));

/* A thunk with a second, local symbol, for renames to a name it already shows. */
__attribute__((noinline)) int thunk_target(int value) { return value * 3; }
__asm__(".pushsection .text\n.globl plain_thunk\n.type plain_thunk, @function\n"
        "plain_thunk:\nthunk_twin:\n    jmp thunk_target\n"
        ".size plain_thunk, .-plain_thunk\n.popsection");
extern int plain_thunk(int value);

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "test") == 0) return middle(plain_thunk(mcp_type_fixture[0]));
    return mcp_patch_fixture[0] + mcp_utf8_fixture[argc] + mcp_long_fixture[argc];
}

void unresolved_jump(void *target) {
    goto *target;
}
