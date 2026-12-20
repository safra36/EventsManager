; Shared declarations for the common library (mem, buf, fmt, crash)
include win64.inc
include winapi.inc

; Growable byte buffer. data may be 0 when cap is 0.
BUF struct
    data         dq ?
    len          dq ?
    cap          dq ?
BUF ends

; mem.asm
externdef g_heap:qword
externdef mem_init:proc
externdef mem_alloc:proc
externdef mem_zalloc:proc
externdef mem_realloc:proc
externdef mem_free:proc
externdef mem_copy:proc
externdef mem_cmp:proc
; buf.asm
externdef buf_reserve:proc
externdef buf_append:proc
externdef buf_consume:proc
externdef buf_free:proc
; fmt.asm
externdef fmt_u64:proc
externdef fmt_hex:proc
externdef parse_u32:proc
externdef parse_hex:proc
externdef str_len:proc
externdef con_write:proc
externdef con_print:proc
externdef fatal:proc
; json.asm
externdef fmt_double:proc
externdef parse_double:proc
externdef json_next_str:proc
; crash.asm
externdef crash_install:proc
