/* Original FRACTURE optional graphics renderer, x86 real mode.
 * Only local VGA display. No arbitrary input, guest loading or execution.
 * Reads the same actual in-guest state as the text implementation.
 * Starts in text; G requests Mode 13h; T restores text.
 */
gfx_mode: .byte 0
gfx_page: .byte 1

gfx_enter:
    movw $0x0013,%ax
    int $0x10
    movw $0x0f00,%ax                 /* Read actual BIOS mode. */
    int $0x10
    cmpb $0x13,%al
    pushfw
    xorw %ax,%ax
    movw %ax,%ds
    movw %ax,%es
    cld
    popfw
    jne gfx_enter_failed
    movw $0x3c8,%dx                  /* VGA DAC indexes 0..10 only. */
    xorb %al,%al
    outb %al,%dx
    incw %dx
    movw $gfx_palette,%si
    movw $33,%cx
    rep outsb
    movb $1,gfx_mode
    ret
gfx_enter_failed:
    call gfx_exit
    ret
gfx_exit:
    movw $0x0003,%ax
    int $0x10
    movw $0x0100,%ax
    movw $0x2000,%cx
    int $0x10
    xorw %ax,%ax
    movw %ax,%ds
    movw %ax,%es
    cld
    movb $0,gfx_mode
    ret

/* Rect args: ES=A000, DI=row*320+x, BX=width, DX=height, AL=color.
 * All commands originate in validated build-time constants only.
 */
gfx_rect:
    pusha
    testw %bx,%bx
    jz gfx_rect_done
    testw %dx,%dx
    jz gfx_rect_done
gfx_rect_row:
    pushw %di
    movw %bx,%cx
    rep stosb
    popw %di
    addw $320,%di
    decw %dx
    jnz gfx_rect_row
gfx_rect_done:
    popa
    ret

/* Paint a 5x7 original bitmap glyph; 6-pixel advance, transparent
 * background. AL=ASCII (space..Z), AH=color, ES=A000, DI=destination.
 * The source is a constant table or bounded embedded fixture/event data.
 */
gfx_glyph:
    pusha
    pushw %ax
    andw $0x00ff,%ax
    cmpw $32,%ax
    jb gfx_glyph_unknown
    cmpw $90,%ax
    jbe gfx_glyph_index
gfx_glyph_unknown:
    movw $63,%ax
gfx_glyph_index:
    subw $32,%ax
    movw $7,%bx
    mulw %bx
    addw $gfx_font,%ax
    movw %ax,%bx
    popw %ax
    movb %ah,%al
    movw $7,%cx
gfx_glyph_row:
    pushw %cx
    pushw %di
    movb (%bx),%dl
    movw $5,%cx
gfx_glyph_bit:
    testb $0x10,%dl
    jz gfx_glyph_blank
    movb %al,%es:(%di)
gfx_glyph_blank:
    incw %di
    shlb $1,%dl
    loop gfx_glyph_bit
    popw %di
    addw $320,%di
    incw %bx
    popw %cx
    loop gfx_glyph_row
    popa
    addw $6,%di
    ret

/* DS:SI immutable bounded source, CX=length, AH=color, ES=A000,
 * DI=position. Advances SI and DI. Registers otherwise preserved.
 */
gfx_text_run:
    jcxz gfx_text_end
gfx_text_next:
    lodsb
    call gfx_glyph
    loop gfx_text_next
gfx_text_end:
    ret

/* A small display list, never arbitrary guest/host commands.
 * Command 1: word offset,width,height; byte color.
 * Command 2: word offset; byte color,length; ASCII text.
 * Command 0: terminator. Every item checked by graphics_assets.py.
 */
gfx_draw_table:
    pushw %ax
    pushw %bx
    pushw %cx
    pushw %dx
    pushw %di
    pushw %es
    movw $0xa000,%ax
    movw %ax,%es
    cld
gfx_table_next:
    lodsb
    cmpb $1,%al
    je gfx_table_rect
    cmpb $2,%al
    jne gfx_table_end
    lodsw
    movw %ax,%di
    lodsb
    movb %al,%ah
    lodsb
    xorw %cx,%cx
    movb %al,%cl
    call gfx_text_run
    jmp gfx_table_next
gfx_table_rect:
    lodsw
    movw %ax,%di
    lodsw
    movw %ax,%bx
    lodsw
    movw %ax,%dx
    lodsb
    call gfx_rect
    jmp gfx_table_next
gfx_table_end:
    popw %es
    popw %di
    popw %dx
    popw %cx
    popw %bx
    popw %ax
    ret

gfx_common:
    movw $gfx_common_bg,%si
    call gfx_draw_table
    xorw %bx,%bx
    movb gfx_page,%bl
    decw %bx
    cmpw $3,%bx
    ja gfx_menu_default
    shlw $1,%bx
    movw gfx_active_tabs(%bx),%si
    call gfx_draw_table
gfx_menu_default:
    movw $gfx_common_text,%si
    call gfx_draw_table
    ret

gfx_overview_page:
    call gfx_common
    movw $gfx_overview,%si
    call gfx_draw_table
    jmp key_loop
gfx_fixture_page:
    call gfx_common
    movw $gfx_fixture,%si
    call gfx_draw_table
    /* Display actual 16 immutable bytes from the same fixture as checksum. */
    movw $0xa000,%ax
    movw %ax,%es
    movw $fixture,%si
    movw $16,%cx
    movw $(81*320+94),%di
    movb $5,%ah
    call gfx_text_run
    cmpb $1,fixture_status
    jne gfx_fixture_failed
    movw $gfx_fixture_ok,%si
    jmp gfx_fixture_result
gfx_fixture_failed:
    movw $gfx_fixture_bad,%si
gfx_fixture_result:
    call gfx_draw_table
    jmp key_loop

gfx_log_page:
    call gfx_common
    movw $gfx_log,%si
    call gfx_draw_table
    xorw %cx,%cx
    movb log_count,%cl
    cmpw $9,%cx
    ja gfx_log_bad
    jcxz gfx_log_complete
    movw $event_log,%bx
    movw $(55*320+91),%di
    movw $0xa000,%ax
    movw %ax,%es
gfx_log_item:
    pushw %cx
    pushw %bx
    pushw %di
    xorw %ax,%ax
    movb (%bx),%al
    cmpw $5,%ax
    ja gfx_log_item_unknown
    shlw $1,%ax
    movw %ax,%bx
    movw gfx_event_labels(%bx),%si
    jmp gfx_log_item_show
gfx_log_item_unknown:
    movw $gfx_event_unknown,%si
gfx_log_item_show:
    /* Every label nul-terminated; at most 36 glyphs and one display row. */
    movb $5,%ah
    movw $36,%cx
gfx_log_char:
    lodsb
    testb %al,%al
    jz gfx_log_item_done
    call gfx_glyph
    loop gfx_log_char
gfx_log_item_done:
    popw %di
    popw %bx
    popw %cx
    incw %bx
    addw $(11*320),%di
    loop gfx_log_item
gfx_log_complete:
    cmpb $0,log_dropped
    je gfx_log_done
    movw $gfx_log_truncated,%si
    call gfx_draw_table
gfx_log_done:
    jmp key_loop
gfx_log_bad:
    movw $gfx_log_invalid,%si
    call gfx_draw_table
    jmp key_loop
gfx_about_page:
    call gfx_common
    movw $gfx_about,%si
    call gfx_draw_table
    jmp key_loop
gfx_halt_page:
    movw $gfx_halt,%si
    call gfx_draw_table
    jmp halt_forever

gfx_active_tabs:
    .word gfx_active1,gfx_active2,gfx_active3,gfx_active4
gfx_event_labels:
    .word gfx_event_boot,gfx_event_overview,gfx_event_ok,gfx_event_bad,gfx_event_log,gfx_event_about
gfx_event_boot: .asciz "BOOT    GUEST ENTRY REACHED"
gfx_event_overview: .asciz "PAGE    OVERVIEW OPENED"
gfx_event_ok: .asciz "FIXTURE CHECKSUM MATCHED"
gfx_event_bad: .asciz "FIXTURE CHECKSUM FAILED"
gfx_event_log: .asciz "PAGE    EVENT JOURNAL OPENED"
gfx_event_about: .asciz "PAGE    SYSTEM LIMITS OPENED"
gfx_event_unknown: .asciz "ERROR   UNKNOWN EVENT"
