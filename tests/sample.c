#include <stdio.h>
#include <string.h>
__attribute__((noinline)) int check_password(const char *input) {
    return strcmp(input, "ctf_mcp_test_secret") == 0;
}
int main(int argc, char **argv) {
    if (argc > 1 && check_password(argv[1])) { puts("access granted"); return 0; }
    puts("access denied"); return 1;
}
