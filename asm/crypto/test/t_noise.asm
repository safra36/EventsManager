; Noise NNpsk0 tests: cacophony vector (go/bus/noise_vector_test.go), a vector with the real SPEC 3.2
; prologue produced by the repo's noise.js, record round trips, and failure paths.
OPTION PROC:PRIVATE
INCLUDE ..\crypto.inc

PUBLIC test_noise

EXTERN t_expect:PROC
EXTERN t_check:PROC
EXTERN t_unhex:PROC
EXTERN t_memeq:PROC
EXTERN t_scratch:BYTE

.data
; --- cacophony Noise_NNpsk0_25519_AESGCM_SHA256
v_pro   db "4a6f686e2047616c74", 0
v_psk   db "54686973206973206d7920417573747269616e20706572737065637469766521", 0
v_ie    db "893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a", 0
v_re    db "bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b", 0
v_hash  db "9f3b1f9afd7767767b5b9d1069844a6154fdbdcc36dfb3e31c0fffc5c973d530", 0
v_p0    db "4c756477696720766f6e204d69736573", 0
v_c0    db "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c7944"
        db "7c37a89fc17813788d30df2d59501d6066f5f8aecc3406bbd9829f2d24a531b1", 0
v_p1    db "4d757272617920526f746862617264", 0
v_c1    db "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843"
        db "2f29d79368ef9de4e1ae7a362fb05bf0ad668e026bf5714554497b3a720461", 0
v_p2    db "462e20412e20486179656b", 0
v_c2    db "7c01e898a6201f36aecee532e29cd0b7f8ffa29d3366ad0dce39a6", 0
v_p3    db "4361726c204d656e676572", 0
v_c3    db "a9ff535aace3db6a1da1a7fb00fe2de2622bb373abad9fb42c00e0", 0
v_p4    db "4a65616e2d426170746973746520536179", 0
v_c4    db "6cfc49a3e65472edc2d0152abe5ce950170a8a47c959f30bd48b5f0aacf29adbfd", 0
v_p5    db "457567656e2042f6686d20766f6e2042617765726b", 0
v_c5    db "9bc86e6d974ed21ba04604a94aa68de21677eb409ead070c0cd569b069ee19ba142aa4c1a9", 0

; --- real prologue (noise.js with fixed ephemerals): psk[i] = 11i+5, ie[i] = i+1, re[i] = a0+i
r_pro   db "eventsmanager/1", 6, "client"
R_PROLEN EQU $ - r_pro
r_m1    db "07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c"
        db "7d7469371c5c6eedb0492a6e045fce6d", 0
r_m2    db "605a725d2a4adfeeb1a29e17edd621c1b7593ee8cdbc44ac6c4ab6e2f805d23c"
        db "a808f3ed74790eefb44bb5c7227c1228", 0
r_h     db "2eb1ea1004db3a136c84068ae4a00616a10dec3beba5a07ef48ca0bc9cb100c3", 0
r_c2s   db "00216cc9f220b4a9b5ea01db2efcd79bf345e5eeb70f7077dc7703bbeb714e6522e810", 0
r_s2c   db "00218de86bf943a02d4b2d60a31ff531211d1fcd08c6867fcf0b838817de8ae5c29286", 0
r_hc    db "hello from client"
r_hs    db "hello from server"

n_m1    db "noise cacophony m1 (initiator write_m1)", 0
n_rm1   db "noise cacophony read_m1 payload", 0
n_m2    db "noise cacophony m2 (responder write_m2)", 0
n_rm2   db "noise cacophony read_m2 payload", 0
n_hi    db "noise cacophony handshake hash (initiator)", 0
n_hr    db "noise cacophony handshake hash (responder)", 0
n_t2    db "noise cacophony transport msg 2 (i->r)", 0
n_t3    db "noise cacophony transport msg 3 (r->i)", 0
n_t4    db "noise cacophony transport msg 4 (i->r)", 0
n_t5    db "noise cacophony transport msg 5 (r->i)", 0
n_to    db "  ...record header + open recovers payload", 0
n_rm1x  db "noise real prologue m1 = noise.js (48 bytes)", 0
n_rm2x  db "noise real prologue m2 = noise.js (48 bytes)", 0
n_rhx   db "noise real prologue handshake hash", 0
n_rc2s  db "noise real prologue client record = noise.js", 0
n_rs2c  db "noise real prologue server record = noise.js", 0
n_rto   db "noise real prologue records open on the other side", 0
n_rt    db "record round trips 0,1,15,16,17,4096,65519 both directions (sealed in place)", 0
n_rnd   db "noise handshake with cr_random keys completes, hashes agree", 0
n_rndr  db "  ...and transport works both ways", 0
n_psk   db "noise read_m1 rejects a wrong psk", 0
n_tm2   db "noise read_m2 rejects a tampered m2", 0
n_low   db "noise write_m2 rejects a low-order initiator ephemeral", 0
n_shrt  db "noise read_m1 rejects 47-byte and 1025-byte messages", 0
n_big   db "record seal rejects 65520-byte plaintext", 0
n_bad   db "record open rejects a tampered record, counter not advanced", 0

u_low   db 0eeh, 30 dup(0ffh), 07fh

; transport messages: name, payload, expected ct, sender cs, receiver cs
tvec    dq n_t2, v_p2, v_c2, cs_is, cs_rr
        dq n_t3, v_p3, v_c3, cs_rs, cs_ir
        dq n_t4, v_p4, v_c4, cs_is, cs_rr
        dq n_t5, v_p5, v_c5, cs_rs, cs_ir
rtlens  dq 0, 1, 15, 16, 17, 4096, 65519

.data?
ALIGN 16
hs_i    db CR_NOISE_HS_SIZE dup(?)
hs_r    db CR_NOISE_HS_SIZE dup(?)
cs_is   db CR_NOISE_CS_SIZE dup(?)
cs_ir   db CR_NOISE_CS_SIZE dup(?)
cs_rs   db CR_NOISE_CS_SIZE dup(?)
cs_rr   db CR_NOISE_CS_SIZE dup(?)
kpsk    db 32 dup(?)
kie     db 32 dup(?)
kre     db 32 dup(?)
pro     db 64 dup(?)
prolen  dq ?
pay     db 64 dup(?)
paylen  dq ?
mbuf    db 1100 dup(?)
obuf    db 1100 dup(?)
rbuf    db 65552 dup(?)
rout    db 65552 dup(?)

.code

; init both sides: hs_i with kie, hs_r with kre, psk = kpsk, prologue = rcx/rdx
init_pair PROC FRAME
        push    rbx
        .pushreg rbx
        push    rsi
        .pushreg rsi
        sub     rsp, 56
        .allocstack 56
        .endprolog
        mov     rbx, rcx
        mov     rsi, rdx
        lea     rcx, hs_i
        lea     rdx, kpsk
        mov     r8, rbx
        mov     r9, rsi
        lea     rax, kie
        mov     [rsp+32], rax
        call    cr_noise_init
        lea     rcx, hs_r
        lea     rdx, kpsk
        mov     r8, rbx
        mov     r9, rsi
        lea     rax, kre
        mov     [rsp+32], rax
        call    cr_noise_init
        add     rsp, 56
        pop     rsi
        pop     rbx
        ret
init_pair ENDP

split_pair PROC FRAME
        sub     rsp, 40
        .allocstack 40
        .endprolog
        lea     rcx, hs_i
        mov     edx, 1
        lea     r8, cs_is
        lea     r9, cs_ir
        call    cr_noise_split
        lea     rcx, hs_r
        xor     edx, edx
        lea     r8, cs_rs
        lea     r9, cs_rr
        call    cr_noise_split
        add     rsp, 40
        ret
split_pair ENDP

; Empty-payload handshake on an initialised pair, then split. -> eax = 1 if every step succeeded.
handshake PROC FRAME
        sub     rsp, 40
        .allocstack 40
        .endprolog
        lea     rcx, hs_i
        xor     edx, edx
        xor     r8d, r8d
        lea     r9, mbuf
        call    cr_noise_write_m1
        cmp     rax, 48
        jne     hfail
        lea     rcx, hs_r
        lea     rdx, mbuf
        mov     r8d, 48
        lea     r9, obuf
        call    cr_noise_read_m1
        test    rax, rax
        jnz     hfail
        lea     rcx, hs_r
        xor     edx, edx
        xor     r8d, r8d
        lea     r9, mbuf + 48
        call    cr_noise_write_m2
        cmp     rax, 48
        jne     hfail
        lea     rcx, hs_i
        lea     rdx, mbuf + 48
        mov     r8d, 48
        lea     r9, obuf
        call    cr_noise_read_m2
        test    rax, rax
        jnz     hfail
        call    split_pair
        mov     eax, 1
        jmp     hdone
hfail:  xor     eax, eax
hdone:  add     rsp, 40
        ret
handshake ENDP

; Seal t_scratch[0..rbx) with cs rcx, open it with cs rdx, compare. -> eax = 1 if it round-tripped.
roundtrip PROC FRAME
        push    rsi
        .pushreg rsi
        push    rdi
        .pushreg rdi
        sub     rsp, 40
        .allocstack 40
        .endprolog
        ; plaintext staged at rbuf + 2 and sealed in place, as the broker does
        mov     [rsp+32], rdx
        mov     r11, rcx
        lea     rdi, rbuf + 2
        lea     rsi, t_scratch
        mov     rcx, rbx
        rep movsb
        mov     rdi, [rsp+32]
        mov     rcx, r11
        lea     rdx, rbuf + 2
        mov     r8, rbx
        lea     r9, rbuf
        call    cr_record_seal
        lea     rcx, [rbx + 18]
        cmp     rax, rcx
        jne     rtf
        movzx   eax, word ptr rbuf
        xchg    al, ah
        lea     rcx, [rbx + 16]
        cmp     rax, rcx
        jne     rtf
        mov     rcx, rdi
        lea     rdx, rbuf + 2
        lea     r8, [rbx + 16]
        lea     r9, rout
        call    cr_record_open
        cmp     rax, rbx
        jne     rtf
        lea     rcx, rout
        lea     rdx, t_scratch
        mov     r8, rbx
        call    t_memeq
        jmp     rtd
rtf:    xor     eax, eax
rtd:    add     rsp, 40
        pop     rdi
        pop     rsi
        ret
roundtrip ENDP

test_noise PROC FRAME
        push    rbx
        .pushreg rbx
        push    rsi
        .pushreg rsi
        push    rdi
        .pushreg rdi
        push    r12
        .pushreg r12
        push    r13
        .pushreg r13
        sub     rsp, 48
        .allocstack 48
        .endprolog

        ; ---------------- cacophony vector
        lea     rcx, kpsk
        lea     rdx, v_psk
        call    t_unhex
        lea     rcx, kie
        lea     rdx, v_ie
        call    t_unhex
        lea     rcx, kre
        lea     rdx, v_re
        call    t_unhex
        lea     rcx, pro
        lea     rdx, v_pro
        call    t_unhex
        lea     rcx, pro
        mov     rdx, rax
        call    init_pair

        lea     rcx, pay
        lea     rdx, v_p0
        call    t_unhex
        mov     paylen, rax
        lea     rcx, hs_i
        lea     rdx, pay
        mov     r8, paylen
        lea     r9, mbuf
        call    cr_noise_write_m1
        mov     rbx, rax
        lea     rcx, n_m1
        lea     rdx, mbuf
        lea     r8, v_c0
        call    t_expect
        lea     rcx, hs_r
        lea     rdx, mbuf
        mov     r8, rbx
        lea     r9, obuf
        call    cr_noise_read_m1
        xor     edx, edx
        cmp     rax, paylen
        jne     @F
        lea     rcx, obuf
        lea     rdx, pay
        mov     r8, paylen
        call    t_memeq
        mov     edx, eax
@@:     lea     rcx, n_rm1
        call    t_check

        lea     rcx, pay
        lea     rdx, v_p1
        call    t_unhex
        mov     paylen, rax
        lea     rcx, hs_r
        lea     rdx, pay
        mov     r8, paylen
        lea     r9, mbuf
        call    cr_noise_write_m2
        mov     rbx, rax
        lea     rcx, n_m2
        lea     rdx, mbuf
        lea     r8, v_c1
        call    t_expect
        lea     rcx, hs_i
        lea     rdx, mbuf
        mov     r8, rbx
        lea     r9, obuf
        call    cr_noise_read_m2
        xor     edx, edx
        cmp     rax, paylen
        jne     @F
        lea     rcx, obuf
        lea     rdx, pay
        mov     r8, paylen
        call    t_memeq
        mov     edx, eax
@@:     lea     rcx, n_rm2
        call    t_check

        lea     rcx, n_hi
        lea     rdx, hs_i + CR_NOISE_HS_H
        lea     r8, v_hash
        call    t_expect
        lea     rcx, n_hr
        lea     rdx, hs_r + CR_NOISE_HS_H
        lea     r8, v_hash
        call    t_expect
        call    split_pair

        lea     rsi, tvec
        mov     r12d, 4
tvl:    lea     rcx, pay
        mov     rdx, [rsi+8]
        call    t_unhex
        mov     rbx, rax
        mov     rcx, [rsi+24]
        lea     rdx, pay
        mov     r8, rbx
        lea     r9, rbuf
        call    cr_record_seal
        mov     rcx, [rsi]
        lea     rdx, rbuf + 2
        mov     r8, [rsi+16]
        call    t_expect
        xor     edi, edi
        movzx   eax, word ptr rbuf
        xchg    al, ah
        lea     rcx, [rbx + 16]
        cmp     rax, rcx
        jne     @F
        mov     rcx, [rsi+32]
        lea     rdx, rbuf + 2
        lea     r8, [rbx + 16]
        lea     r9, rout
        call    cr_record_open
        cmp     rax, rbx
        jne     @F
        lea     rcx, rout
        lea     rdx, pay
        mov     r8, rbx
        call    t_memeq
        mov     edi, eax
@@:     lea     rcx, n_to
        mov     edx, edi
        call    t_check
        add     rsi, 40
        dec     r12d
        jnz     tvl

        ; ---------------- real prologue, fixed keys, compared with noise.js output
        lea     rdi, kpsk
        xor     ecx, ecx
@@:     imul    eax, ecx, 11
        add     eax, 5
        mov     [rdi + rcx], al
        lea     eax, [rcx + 1]
        lea     r8, kie
        mov     [r8 + rcx], al
        lea     eax, [rcx + 0a0h]
        lea     r8, kre
        mov     [r8 + rcx], al
        inc     ecx
        cmp     ecx, 32
        jb      @B
        lea     rcx, r_pro
        mov     edx, R_PROLEN
        call    init_pair
        call    handshake
        mov     ebx, eax
        lea     rcx, n_rm1x
        lea     rdx, mbuf
        lea     r8, r_m1
        call    t_expect
        lea     rcx, n_rm2x
        lea     rdx, mbuf + 48
        lea     r8, r_m2
        call    t_expect
        lea     rcx, n_rhx
        lea     rdx, hs_i + CR_NOISE_HS_H
        lea     r8, r_h
        call    t_expect
        lea     rcx, cs_is
        lea     rdx, r_hc
        mov     r8d, 17
        lea     r9, rbuf
        call    cr_record_seal
        lea     rcx, n_rc2s
        lea     rdx, rbuf
        lea     r8, r_c2s
        call    t_expect
        lea     rcx, cs_rr
        lea     rdx, rbuf + 2
        mov     r8d, 33
        lea     r9, rout
        call    cr_record_open
        mov     r12, rax
        lea     rcx, cs_rs
        lea     rdx, r_hs
        mov     r8d, 17
        lea     r9, rbuf
        call    cr_record_seal
        lea     rcx, n_rs2c
        lea     rdx, rbuf
        lea     r8, r_s2c
        call    t_expect
        lea     rcx, cs_ir
        lea     rdx, rbuf + 2
        mov     r8d, 33
        lea     r9, rout
        call    cr_record_open
        xor     edx, edx
        cmp     rax, 17
        jne     @F
        cmp     r12, 17
        jne     @F
        mov     edx, ebx
@@:     lea     rcx, n_rto
        call    t_check

        ; record round trips on the established sessions, pattern plaintext
        lea     rdi, t_scratch
        xor     ecx, ecx
@@:     lea     eax, [rcx*4 + rcx + 1]
        mov     [rdi + rcx], al
        inc     ecx
        cmp     ecx, 65536
        jb      @B
        lea     rsi, rtlens
        mov     r12d, 7
        mov     r13d, 1
rtl:    mov     rbx, [rsi]
        lea     rcx, cs_is
        lea     rdx, cs_rr
        call    roundtrip
        and     r13d, eax
        lea     rcx, cs_rs
        lea     rdx, cs_ir
        call    roundtrip
        and     r13d, eax
        add     rsi, 8
        dec     r12d
        jnz     rtl
        lea     rcx, n_rt
        mov     edx, r13d
        call    t_check

        ; open rejects a tampered record and the counter stays put
        mov     ebx, 100
        lea     rcx, cs_is
        lea     rdx, t_scratch
        mov     r8, rbx
        lea     r9, rbuf
        call    cr_record_seal
        xor     byte ptr rbuf[2 + 50], 1
        lea     rcx, cs_rr
        lea     rdx, rbuf + 2
        mov     r8d, 116
        lea     r9, rout
        call    cr_record_open
        xor     r13d, r13d
        cmp     rax, -1
        jne     @F
        xor     byte ptr rbuf[2 + 50], 1
        lea     rcx, cs_rr
        lea     rdx, rbuf + 2
        mov     r8d, 116
        lea     r9, rout
        call    cr_record_open
        cmp     rax, 100
        sete    r13b
@@:     lea     rcx, n_bad
        mov     edx, r13d
        call    t_check

        lea     rcx, cs_is
        lea     rdx, t_scratch
        mov     r8d, 65520
        lea     r9, rbuf
        call    cr_record_seal
        xor     edx, edx
        cmp     rax, -1
        sete    dl
        lea     rcx, n_big
        call    t_check

        ; ---------------- random keys (production path)
        lea     rcx, kpsk
        mov     edx, 32
        call    cr_random
        mov     ebx, eax
        lea     rcx, kie
        mov     edx, 32
        call    cr_random
        or      ebx, eax
        lea     rcx, kre
        mov     edx, 32
        call    cr_random
        or      ebx, eax
        lea     rcx, r_pro
        mov     edx, R_PROLEN
        call    init_pair
        call    handshake
        xor     edx, edx
        test    ebx, ebx
        jnz     @F
        test    eax, eax
        jz      @F
        lea     rcx, hs_i + CR_NOISE_HS_H
        lea     rdx, hs_r + CR_NOISE_HS_H
        mov     r8d, 32
        call    t_memeq
        mov     edx, eax
@@:     lea     rcx, n_rnd
        call    t_check
        mov     ebx, 4096
        lea     rcx, cs_is
        lea     rdx, cs_rr
        call    roundtrip
        mov     r13d, eax
        lea     rcx, cs_rs
        lea     rdx, cs_ir
        call    roundtrip
        and     eax, r13d
        lea     rcx, n_rndr
        mov     edx, eax
        call    t_check

        ; ---------------- failure paths
        ; responder with a different psk
        lea     rcx, r_pro
        mov     edx, R_PROLEN
        call    init_pair
        lea     rcx, hs_i
        xor     edx, edx
        xor     r8d, r8d
        lea     r9, mbuf
        call    cr_noise_write_m1
        xor     byte ptr kpsk, 1
        lea     rcx, hs_r
        lea     rdx, kpsk
        lea     r8, r_pro
        mov     r9d, R_PROLEN
        lea     rax, kre
        mov     [rsp+32], rax
        call    cr_noise_init
        xor     byte ptr kpsk, 1
        lea     rcx, hs_r
        lea     rdx, mbuf
        mov     r8d, 48
        lea     r9, obuf
        call    cr_noise_read_m1
        xor     edx, edx
        cmp     rax, -1
        sete    dl
        lea     rcx, n_psk
        call    t_check

        ; tampered m2
        lea     rcx, r_pro
        mov     edx, R_PROLEN
        call    init_pair
        lea     rcx, hs_i
        xor     edx, edx
        xor     r8d, r8d
        lea     r9, mbuf
        call    cr_noise_write_m1
        lea     rcx, hs_r
        lea     rdx, mbuf
        mov     r8d, 48
        lea     r9, obuf
        call    cr_noise_read_m1
        lea     rcx, hs_r
        xor     edx, edx
        xor     r8d, r8d
        lea     r9, mbuf
        call    cr_noise_write_m2
        xor     byte ptr mbuf[40], 4
        lea     rcx, hs_i
        lea     rdx, mbuf
        mov     r8d, 48
        lea     r9, obuf
        call    cr_noise_read_m2
        xor     edx, edx
        cmp     rax, -1
        sete    dl
        lea     rcx, n_tm2
        call    t_check

        ; initiator advertises a low-order ephemeral: m1 authenticates, but ee is all zero
        lea     rcx, r_pro
        mov     edx, R_PROLEN
        call    init_pair
        lea     rdi, hs_i + CR_NOISE_HS_EPUB
        lea     rsi, u_low
        mov     ecx, 32
        rep movsb
        lea     rcx, hs_i
        xor     edx, edx
        xor     r8d, r8d
        lea     r9, mbuf
        call    cr_noise_write_m1
        lea     rcx, hs_r
        lea     rdx, mbuf
        mov     r8d, 48
        lea     r9, obuf
        call    cr_noise_read_m1
        mov     rbx, rax
        lea     rcx, hs_r
        xor     edx, edx
        xor     r8d, r8d
        lea     r9, mbuf
        call    cr_noise_write_m2
        xor     edx, edx
        test    rbx, rbx
        jnz     @F
        cmp     rax, -1
        sete    dl
@@:     lea     rcx, n_low
        call    t_check

        ; length limits
        lea     rcx, r_pro
        mov     edx, R_PROLEN
        call    init_pair
        lea     rcx, hs_r
        lea     rdx, mbuf
        mov     r8d, 47
        lea     r9, obuf
        call    cr_noise_read_m1
        mov     rbx, rax
        lea     rcx, hs_r
        lea     rdx, mbuf
        mov     r8d, 1025
        lea     r9, obuf
        call    cr_noise_read_m1
        and     rax, rbx
        xor     edx, edx
        cmp     rax, -1
        sete    dl
        lea     rcx, n_shrt
        call    t_check

        add     rsp, 48
        pop     r13
        pop     r12
        pop     rdi
        pop     rsi
        pop     rbx
        ret
test_noise ENDP

END
