/* Original FRACTURE Mini OS, BIOS x86 real mode, fixed immutable fixtures.
 * No command shell, file system, arbitrary machine-code loader, disk writes,
 * network or host-service calls. Guest VGA + BIOS keyboard only.
 */
.code16
.section .text
.global _start
_start:
    .ascii "FMS1"
    .word 1
guest_entry:                       /* boot.S jumps to 0000:8006 */
    cli
    xorw %ax,%ax
    movw %ax,%ds
    movw %ax,%es
    movw %ax,%ss
    movw $0x7c00,%sp
    cld
    sti
    movw $0x0003,%ax                /* VGA 80x25 text mode */
    int $0x10
    movw $0x0100,%ax                /* hide cursor */
    movw $0x2000,%cx
    int $0x10
    xorw %ax,%ax
    movw %ax,%ds
    cld
    movb $0,log_count
    movb $0,fixture_status
    movb $0,log_dropped
    movb $0,%al                    /* boot reached */
    call append_event
    jmp render_overview
key_loop:
    xorw %ax,%ax
    int $0x16                      /* wait for a keyboard event */
    pushw %ax
    xorw %ax,%ax
    movw %ax,%ds
    popw %ax
    cld
    cmpb $'1',%al
    je choose_overview
    cmpb $'2',%al
    je choose_fixture
    cmpb $'3',%al
    je choose_log
    cmpb $'4',%al
    je choose_about
    cmpb $'G',%al
    je choose_graphics
    cmpb $'g',%al
    je choose_graphics
    cmpb $'T',%al
    je choose_text
    cmpb $'t',%al
    je choose_text
    cmpb $'Q',%al
    je choose_halt
    cmpb $'q',%al
    je choose_halt
    jmp key_loop                  /* unsupported key does nothing */
choose_graphics:
    cmpb $1,gfx_mode
    je key_loop
    call gfx_enter
    jmp render_current
choose_text:
    cmpb $0,gfx_mode
    je key_loop
    call gfx_exit
    jmp render_current
render_current:
    cmpb $2,gfx_page
    je render_fixture
    cmpb $3,gfx_page
    je render_log
    cmpb $4,gfx_page
    je render_about
    jmp render_overview
choose_overview:
    movb $1,%al
    call append_event
    jmp render_overview
choose_fixture:
    /* Real deterministic additive checksum of embedded bytes. No external input.
       This is an arithmetic sanity check, NOT malware classification. */
    xorw %bx,%bx
    movw $fixture,%si
    movw $16,%cx
checksum_loop:
    xorw %ax,%ax
    lodsb
    addw %ax,%bx
    loop checksum_loop
    movb $2,fixture_status
    movb $3,%al
    cmpw $0x0411,%bx
    jne fixture_done
    movb $1,fixture_status
    movb $2,%al
fixture_done:
    call append_event
    jmp render_fixture
choose_log:
    movb $4,%al
    call append_event
    jmp render_log
choose_about:
    movb $5,%al
    call append_event
    jmp render_about
choose_halt:
    /* Clear ephemeral log and status (not a physical RAM wipe). */
    movb $0,log_count
    movb $0,log_dropped
    movb $0,fixture_status
    xorw %ax,%ax
    movw %ax,%es
    movw $event_log,%di
    movw $9,%cx
    cld
    rep stosb
    cmpb $1,gfx_mode
    je gfx_halt_page
    call clear_screen
    movw $screen_halt,%si
    call render_table
halt_forever:
    cli
    hlt
    jmp halt_forever

render_overview:
    movb $1,gfx_page
    cmpb $1,gfx_mode
    je gfx_overview_page
    call render_common
    movw $screen_overview,%si
    call render_table
    jmp key_loop
render_fixture:
    movb $2,gfx_page
    cmpb $1,gfx_mode
    je gfx_fixture_page
    call render_common
    movw $screen_fixture,%si
    call render_table
    cmpb $1,fixture_status
    jne fixture_bad
    movw $screen_fixture_ok,%si
    jmp fixture_show_status
fixture_bad:
    movw $screen_fixture_bad,%si
fixture_show_status:
    call render_table
    jmp key_loop
render_log:
    movb $3,gfx_page
    cmpb $1,gfx_mode
    je gfx_log_page
    call render_common
    movw $screen_log,%si
    call render_table
    /* Last nine actual menu/fixture events, in chronological order. */
    movb log_count,%cl
    xorb %ch,%ch
    cmpw $9,%cx
    ja log_invalid
    movw $event_log,%bx
    movw $(7*160+6),%di
    jcxz log_done
log_render_loop:
    pushw %cx
    pushw %bx
    pushw %di
    xorw %ax,%ax
    movb (%bx),%al
    cmpw $5,%ax
    ja log_unknown
    shlw $1,%ax
    movw %ax,%bx
    movw event_texts(%bx),%si
    jmp log_draw
log_unknown:
    movw $event_invalid,%si
log_draw:
    movb $0x07,%ah
    call render_string
    popw %di
    popw %bx
    popw %cx
    addw $160,%di
    incw %bx
    loop log_render_loop
log_done:
    cmpb $0,log_dropped
    je key_loop
    movw $screen_log_truncated,%si
    call render_table
    jmp key_loop
log_invalid:
    movw $screen_log_invalid,%si
    call render_table
    jmp key_loop
render_about:
    movb $4,gfx_page
    cmpb $1,gfx_mode
    je gfx_about_page
    call render_common
    movw $screen_about,%si
    call render_table
    jmp key_loop

/* Bounded log: codes 0..5; at most nine; saturating truncation flag. */
append_event:
    pushw %ax
    pushw %bx
    pushw %cx
    pushw %si
    pushw %di
    cmpb $5,%al
    ja append_exit
    xorw %bx,%bx
    movb log_count,%bl
    cmpw $9,%bx
    ja append_exit
    jb append_space
    movw $event_log+1,%si
    movw $event_log,%di
    pushw %ax
    xorw %ax,%ax
    movw %ax,%es
    cld
    movw $8,%cx
    rep movsb
    popw %ax
    movb $1,log_dropped
    movw $8,%bx
    jmp append_store
append_space:
    incb log_count
append_store:
    movb %al,event_log(%bx)
append_exit:
    popw %di
    popw %si
    popw %cx
    popw %bx
    popw %ax
    ret

clear_screen:
    movw $0xb800,%ax
    movw %ax,%es
    xorw %di,%di
    movw $2000,%cx
    movw $0x0720,%ax
    cld
    rep stosw
    ret
render_common:
    call clear_screen
    movw $screen_common,%si
    call render_table
    ret
/* Table records: word VGA byte offset, byte style, byte count, ASCII chars;
 * 0xFFFF ends. Generated records validated before assembly. Bounds checked here too. */
render_table:
    movw $0xb800,%ax
    movw %ax,%es
    cld
table_next:
    lodsw
    cmpw $0xffff,%ax
    je table_end
    testw $1,%ax
    jnz table_end
    cmpw $3998,%ax
    ja table_end
    movw %ax,%di
    lodsb
    movb %al,%ah
    lodsb
    xorb %ch,%ch
    movb %al,%cl
    testw %cx,%cx
    jz table_end
    cmpw $80,%cx
    ja table_end
    pushw %ax
    movw %cx,%ax
    shlw $1,%ax
    addw %di,%ax
    cmpw $4000,%ax
    popw %ax
    ja table_end
table_char:
    lodsb
    stosw
    loop table_char
    jmp table_next
table_end:
    ret
/* Fixed, nul-terminated source, bounded to max 72 chars and end of VGA. */
render_string:
    pushw %cx
    pushw %ax
    movw $0xb800,%ax
    movw %ax,%es
    popw %ax
    movw $72,%cx
    cld
str_next:
    cmpw $3998,%di
    ja str_done
    lodsb
    testb %al,%al
    jz str_done
    stosw
    loop str_next
str_done:
    popw %cx
    ret

fixture: .ascii "LAB-FIXTURE-0001"
fixture_status: .byte 0
log_count: .byte 0
log_dropped: .byte 0
event_log: .space 9,0
.align 2
event_texts:
    .word event_boot,event_overview,event_fixture_ok,event_fixture_bad,event_view_log,event_about
event_boot: .asciz "BOOT      Guest entry reached; VGA and keyboard initialized."
event_overview: .asciz "PAGE      Overview opened."
event_fixture_ok: .asciz "FIXTURE   Embedded 16-byte checksum matched."
event_fixture_bad: .asciz "FIXTURE   Embedded check failed; no external data accepted."
event_view_log: .asciz "PAGE      Event journal opened."
event_about: .asciz "PAGE      System limits opened."
event_invalid: .asciz "ERROR     Invalid local event; ignored."

.include "build/screens.inc"
.include "src/graphics.S"
.include "build/graphics.inc"
