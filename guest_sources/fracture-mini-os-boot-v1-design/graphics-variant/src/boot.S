/* FRACTURE Mini OS: original fixed, read-only BIOS floppy boot sector.
 * Real-mode x86; reads exactly sectors 2..17 of cylinder 0/head 0.
 * This guest is not Windows and is not a security boundary.
 */
.code16
.section .text
.global _start
_start:
    cli
    xorw %ax,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    movw $0x7c00,%sp
    cld
    sti
    ljmp $0,$boot_entry
boot_entry:
    movb %dl,boot_drive
    movb $3,attempts
retry:
    xorw %ax,%ax
    movw %ax,%ds
    movw %ax,%es
    movb boot_drive,%dl
    int $0x13
    xorw %ax,%ax
    movw %ax,%ds
    movw %ax,%es
    movw $0x8000,%bx
    movw $0x0210,%ax
    movw $0x0002,%cx
    xorw %dx,%dx
    movb boot_drive,%dl
    int $0x13
    jnc verify
    xorw %ax,%ax
    movw %ax,%ds
    decb attempts
    jnz retry
    jmp disk_fail
verify:
    xorw %ax,%ax
    movw %ax,%ds
    movw %ax,%es
    cld
    cmpl $0x31534d46,0x8000 /* little-endian "FMS1" */
    jne integrity_fail
    cmpw $1,0x8004
    jne integrity_fail
    xorw %bx,%bx
    movw $0x8000,%si
    movw $4096,%cx
sum_loop:
    lodsw
    addw %ax,%bx
    loop sum_loop
    testw %bx,%bx
    jnz integrity_fail
    ljmp $0,$0x8006
disk_fail:
    movw $disk_message,%si
    jmp print_fail
integrity_fail:
    movw $integrity_message,%si
print_fail:
    cld
next_char:
    lodsb
    testb %al,%al
    jz stopped
    pushw %si
    pushw %ds
    movw $0x0007,%bx
    movb $0x0e,%ah
    int $0x10
    popw %ds
    popw %si
    jmp next_char
stopped:
    cli
    hlt
    jmp stopped
boot_drive: .byte 0
attempts: .byte 0
disk_message: .asciz "FRACTURE BOOT ERROR: disk read failed. Stop."
integrity_message: .asciz "FRACTURE BOOT ERROR: guest image corrupt. Stop."
.org 510
.word 0xaa55
