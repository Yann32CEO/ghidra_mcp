.text
.globl main
.type main,@function
main:
    xor %eax,%eax
    ud2
.size main,.-main
# Intentionally outside main's symbol/body and after a terminator.
    cmp $0x41,%edi
    sete %al
    movzbl %al,%eax
    ret
.globl known_after
.type known_after,@function
known_after:
    xor %eax,%eax
    ret
.size known_after,.-known_after
.section .note.GNU-stack,"",@progbits
