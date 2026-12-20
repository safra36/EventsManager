; Throughput line: AES-256-GCM seal/open on max-size records and X25519 ops per second.
OPTION PROC:PRIVATE
INCLUDE ..\crypto.inc

PUBLIC test_speed

EXTERN QueryPerformanceCounter:PROC
EXTERN QueryPerformanceFrequency:PROC
EXTERN t_print:PROC
EXTERN t_udec:PROC
EXTERN t_scratch:BYTE

GCM_ITERS EQU 3000
X_ITERS   EQU 5000

.data
s_seal  db "speed: aes-256-gcm seal 65519-byte records ", 0
s_open  db " MB/s, open ", 0
s_x     db " MB/s; x25519 ", 0
s_end   db " ops/s", 13, 10, 0

.data?
ALIGN 16
sctx    db CR_GCM_CTX_SIZE dup(?)
sbuf    db 65552 dup(?)
freq    dq ?
t0      dq ?
t1      dq ?
xk      db 32 dup(?)
xo      db 32 dup(?)

.code

; rbx = bytes processed -> prints bytes / elapsed(t0, t1) in MB/s
mbps PROC FRAME
        sub     rsp, 40
        .allocstack 40
        .endprolog
        mov     rax, rbx
        mul     freq
        mov     rcx, t1
        sub     rcx, t0
        imul    rcx, rcx, 1000000
        div     rcx
        mov     rcx, rax
        call    t_udec
        add     rsp, 40
        ret
mbps ENDP

test_speed PROC FRAME
        push    rbx
        .pushreg rbx
        push    rsi
        .pushreg rsi
        sub     rsp, 72
        .allocstack 72
        .endprolog
        lea     rcx, freq
        call    QueryPerformanceFrequency
        lea     rcx, sctx
        lea     rdx, t_scratch
        call    cr_gcm_init

        lea     rcx, t0
        call    QueryPerformanceCounter
        mov     esi, GCM_ITERS
sl:     lea     rcx, sctx
        mov     edx, esi
        xor     r8d, r8d
        xor     r9d, r9d
        lea     rax, t_scratch
        mov     [rsp+32], rax
        mov     qword ptr [rsp+40], CR_RECORD_MAX_PT
        lea     rax, sbuf
        mov     [rsp+48], rax
        call    cr_gcm_seal
        dec     esi
        jnz     sl
        lea     rcx, t1
        call    QueryPerformanceCounter
        lea     rcx, s_seal
        call    t_print
        mov     rbx, GCM_ITERS * CR_RECORD_MAX_PT
        call    mbps

        ; sbuf holds the record sealed with n = 1; open it repeatedly
        lea     rcx, t0
        call    QueryPerformanceCounter
        mov     esi, GCM_ITERS
ol:     lea     rcx, sctx
        mov     edx, 1
        xor     r8d, r8d
        xor     r9d, r9d
        lea     rax, sbuf
        mov     [rsp+32], rax
        mov     qword ptr [rsp+40], CR_RECORD_MAX_PT + 16
        lea     rax, t_scratch
        mov     [rsp+48], rax
        call    cr_gcm_open
        dec     esi
        jnz     ol
        lea     rcx, t1
        call    QueryPerformanceCounter
        lea     rcx, s_open
        call    t_print
        mov     rbx, GCM_ITERS * CR_RECORD_MAX_PT
        call    mbps

        lea     rcx, xk
        mov     edx, 32
        call    cr_random
        lea     rcx, t0
        call    QueryPerformanceCounter
        mov     esi, X_ITERS
xl:     lea     rcx, xo
        lea     rdx, xk
        lea     r8, xk
        call    cr_x25519
        dec     esi
        jnz     xl
        lea     rcx, t1
        call    QueryPerformanceCounter
        lea     rcx, s_x
        call    t_print
        mov     eax, X_ITERS
        mul     freq
        mov     rcx, t1
        sub     rcx, t0
        div     rcx
        mov     rcx, rax
        call    t_udec
        lea     rcx, s_end
        call    t_print
        add     rsp, 72
        pop     rsi
        pop     rbx
        ret
test_speed ENDP

END
