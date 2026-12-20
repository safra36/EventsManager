; X25519 (RFC 7748) over GF(2^255 - 19), constant time.
; Field elements: 4 x u64 little-endian limbs, kept partially reduced (any value < 2^256); every
; operation folds carries with 2^256 = 38 (mod p) using masks/imul, never branches on data.
; Only the final output is brought to canonical form (< p), also branch-free (cmov).
OPTION PROC:PRIVATE

PUBLIC cr_x25519
PUBLIC cr_x25519_base

; ladder frame slots (32 bytes each, rsp-relative)
S_K     EQU 0
S_X1    EQU 32
S_X2    EQU 64
S_Z2    EQU 96
S_X3    EQU 128
S_Z3    EQU 160
S_A     EQU 192
S_AA    EQU 224
S_B     EQU 256
S_BB    EQU 288
S_E     EQU 320
S_C     EQU 352
S_D     EQU 384
S_DA    EQU 416
S_CB    EQU 448
S_T0    EQU 480
S_T1    EQU 512
S_T2    EQU 544
S_T3    EQU 576
S_OUT   EQU 608
S_T     EQU 616
S_SWAP  EQU 624
FRAMESZ EQU 632

.const
ALIGN 16
basepoint db 9, 31 dup(0)

; field-op call helpers: rdi = out, rsi = a, rbx = b
LFEOP MACRO fnc, o, a, b
        lea     rdi, [rsp + o]
        lea     rsi, [rsp + a]
        lea     rbx, [rsp + b]
        call    fnc
ENDM
LMUL MACRO o, a, b
        LFEOP     fe_mul, o, a, b
ENDM
LSQR MACRO o, a
        LFEOP     fe_mul, o, a, a
ENDM
LADD MACRO o, a, b
        LFEOP     fe_add, o, a, b
ENDM
LSUB MACRO o, a, b
        LFEOP     fe_sub, o, a, b
ENDM
; o = a^(2^n)
LSQRN MACRO o, a, n
        lea     rdi, [rsp + o]
        lea     rsi, [rsp + a]
        mov     ebp, n
        call    fe_sqrn
ENDM

; Swap 32-byte slots a and b when rax = all ones, keep them when rax = 0. Clobbers rcx, rdx, r8.
CSWAP MACRO a, b
        LOCAL i
        i = 0
        REPT 4
        mov     rcx, [rsp + a + i*8]
        mov     rdx, [rsp + b + i*8]
        mov     r8, rcx
        xor     r8, rdx
        and     r8, rax
        xor     rcx, r8
        xor     rdx, r8
        mov     [rsp + a + i*8], rcx
        mov     [rsp + b + i*8], rdx
        i = i + 1
        ENDM
ENDM

.code

; fe_mul: [rdi] = [rsi] * [rbx] mod p (partially reduced). In place is fine: all loads precede stores.
; Internal leaf. Clobbers rax, rcx, rdx, r8-r15. Preserves rbx, rbp, rsi, rdi.
fe_mul PROC
        mov     rdx, [rsi]
        mulx    r9, r8, [rbx]
        mulx    r10, rax, [rbx+8]
        add     r9, rax
        mulx    r11, rax, [rbx+16]
        adc     r10, rax
        mulx    r12, rax, [rbx+24]
        adc     r11, rax
        adc     r12, 0

        ; rows 1..3: two interleaved carry chains (CF for low halves, OF for high halves)
        mov     rdx, [rsi+8]
        xor     eax, eax
        mulx    rcx, rax, [rbx]
        adcx    r9, rax
        adox    r10, rcx
        mulx    rcx, rax, [rbx+8]
        adcx    r10, rax
        adox    r11, rcx
        mulx    rcx, rax, [rbx+16]
        adcx    r11, rax
        adox    r12, rcx
        mulx    r13, rax, [rbx+24]
        adcx    r12, rax
        mov     eax, 0
        adox    r13, rax
        adcx    r13, rax

        mov     rdx, [rsi+16]
        xor     eax, eax
        mulx    rcx, rax, [rbx]
        adcx    r10, rax
        adox    r11, rcx
        mulx    rcx, rax, [rbx+8]
        adcx    r11, rax
        adox    r12, rcx
        mulx    rcx, rax, [rbx+16]
        adcx    r12, rax
        adox    r13, rcx
        mulx    r14, rax, [rbx+24]
        adcx    r13, rax
        mov     eax, 0
        adox    r14, rax
        adcx    r14, rax

        mov     rdx, [rsi+24]
        xor     eax, eax
        mulx    rcx, rax, [rbx]
        adcx    r11, rax
        adox    r12, rcx
        mulx    rcx, rax, [rbx+8]
        adcx    r12, rax
        adox    r13, rcx
        mulx    rcx, rax, [rbx+16]
        adcx    r13, rax
        adox    r14, rcx
        mulx    r15, rax, [rbx+24]
        adcx    r14, rax
        mov     eax, 0
        adox    r15, rax
        adcx    r15, rax

        ; fold the high 256 bits: lo + 38*hi, then the small top word, then a final 0/38
        mov     edx, 38
        xor     eax, eax
        mulx    rcx, rax, r12
        adcx    r8, rax
        adox    r9, rcx
        mulx    rcx, rax, r13
        adcx    r9, rax
        adox    r10, rcx
        mulx    rcx, rax, r14
        adcx    r10, rax
        adox    r11, rcx
        mulx    r12, rax, r15
        adcx    r11, rax
        mov     eax, 0
        adox    r12, rax
        adcx    r12, rax
        imul    r12, r12, 38
        add     r8, r12
        adc     r9, 0
        adc     r10, 0
        adc     r11, 0
        ; a carry here means the value wrapped to something tiny, so +38 cannot carry again
        sbb     rax, rax
        and     eax, 38
        add     r8, rax
        mov     [rdi], r8
        mov     [rdi+8], r9
        mov     [rdi+16], r10
        mov     [rdi+24], r11
        ret
fe_mul ENDP

; fe_sqrn: [rdi] = [rsi]^(2^ebp), ebp >= 1. Internal leaf. Clobbers as fe_mul plus rbx, rsi, rbp.
fe_sqrn PROC
        mov     rbx, rsi
        call    fe_mul
        mov     rsi, rdi
        mov     rbx, rdi
@@:     dec     ebp
        jz      @F
        call    fe_mul
        jmp     @B
@@:     ret
fe_sqrn ENDP

; fe_add: [rdi] = [rsi] + [rbx]. Internal leaf. Clobbers rax, r8-r11.
fe_add PROC
        mov     r8, [rsi]
        mov     r9, [rsi+8]
        mov     r10, [rsi+16]
        mov     r11, [rsi+24]
        add     r8, [rbx]
        adc     r9, [rbx+8]
        adc     r10, [rbx+16]
        adc     r11, [rbx+24]
        sbb     rax, rax
        and     eax, 38
        add     r8, rax
        adc     r9, 0
        adc     r10, 0
        adc     r11, 0
        sbb     rax, rax
        and     eax, 38
        add     r8, rax
        mov     [rdi], r8
        mov     [rdi+8], r9
        mov     [rdi+16], r10
        mov     [rdi+24], r11
        ret
fe_add ENDP

; fe_sub: [rdi] = [rsi] - [rbx]. Internal leaf. Clobbers rax, r8-r11.
fe_sub PROC
        mov     r8, [rsi]
        mov     r9, [rsi+8]
        mov     r10, [rsi+16]
        mov     r11, [rsi+24]
        sub     r8, [rbx]
        sbb     r9, [rbx+8]
        sbb     r10, [rbx+16]
        sbb     r11, [rbx+24]
        ; a borrow added 2^256 = 38 (mod p) too much; take 38 back (second borrow: same, cannot recur)
        sbb     rax, rax
        and     eax, 38
        sub     r8, rax
        sbb     r9, 0
        sbb     r10, 0
        sbb     r11, 0
        sbb     rax, rax
        and     eax, 38
        sub     r8, rax
        mov     [rdi], r8
        mov     [rdi+8], r9
        mov     [rdi+16], r10
        mov     [rdi+24], r11
        ret
fe_sub ENDP

; fe_mul_a24: [rdi] = [rsi] * 121665. Internal leaf. Clobbers rax, rcx, rdx, r8-r11.
fe_mul_a24 PROC
        mov     edx, 121665
        mulx    r9, r8, [rsi]
        mulx    r10, rax, [rsi+8]
        add     r9, rax
        mulx    r11, rax, [rsi+16]
        adc     r10, rax
        mulx    rcx, rax, [rsi+24]
        adc     r11, rax
        adc     rcx, 0
        imul    rcx, rcx, 38
        add     r8, rcx
        adc     r9, 0
        adc     r10, 0
        adc     r11, 0
        sbb     rax, rax
        and     eax, 38
        add     r8, rax
        mov     [rdi], r8
        mov     [rdi+8], r9
        mov     [rdi+16], r10
        mov     [rdi+24], r11
        ret
fe_mul_a24 ENDP

; cr_x25519(rcx = out[32], rdx = scalar[32], r8 = u[32]) -> eax = 0, or -1 if the output is all zero.
cr_x25519 PROC FRAME
        push    rbx
        .pushreg rbx
        push    rbp
        .pushreg rbp
        push    rdi
        .pushreg rdi
        push    rsi
        .pushreg rsi
        push    r12
        .pushreg r12
        push    r13
        .pushreg r13
        push    r14
        .pushreg r14
        push    r15
        .pushreg r15
        sub     rsp, FRAMESZ
        .allocstack FRAMESZ
        .endprolog
        mov     [rsp + S_OUT], rcx

        ; clamp a private copy of the scalar
        mov     rax, [rdx]
        and     al, 0F8h
        mov     [rsp + S_K], rax
        mov     rax, [rdx+8]
        mov     [rsp + S_K + 8], rax
        mov     rax, [rdx+16]
        mov     [rsp + S_K + 16], rax
        mov     rax, [rdx+24]
        btr     rax, 63
        bts     rax, 62
        mov     [rsp + S_K + 24], rax

        ; x1 = x3 = u with bit 255 masked; x2 = 1, z2 = 0, z3 = 1
        mov     rax, [r8]
        mov     [rsp + S_X1], rax
        mov     [rsp + S_X3], rax
        mov     rax, [r8+8]
        mov     [rsp + S_X1 + 8], rax
        mov     [rsp + S_X3 + 8], rax
        mov     rax, [r8+16]
        mov     [rsp + S_X1 + 16], rax
        mov     [rsp + S_X3 + 16], rax
        mov     rax, [r8+24]
        btr     rax, 63
        mov     [rsp + S_X1 + 24], rax
        mov     [rsp + S_X3 + 24], rax
        xor     eax, eax
        mov     [rsp + S_X2 + 8], rax
        mov     [rsp + S_X2 + 16], rax
        mov     [rsp + S_X2 + 24], rax
        mov     [rsp + S_Z2], rax
        mov     [rsp + S_Z2 + 8], rax
        mov     [rsp + S_Z2 + 16], rax
        mov     [rsp + S_Z2 + 24], rax
        mov     [rsp + S_Z3 + 8], rax
        mov     [rsp + S_Z3 + 16], rax
        mov     [rsp + S_Z3 + 24], rax
        mov     [rsp + S_SWAP], rax
        inc     eax
        mov     [rsp + S_X2], rax
        mov     [rsp + S_Z3], rax

        mov     qword ptr [rsp + S_T], 254
ladder: ; bit t of k: the byte index depends only on the public loop counter
        mov     rcx, [rsp + S_T]
        mov     rax, rcx
        shr     rax, 3
        movzx   eax, byte ptr [rsp + S_K + rax]
        and     ecx, 7
        shr     eax, cl
        and     eax, 1
        mov     rdx, [rsp + S_SWAP]
        mov     [rsp + S_SWAP], rax
        xor     rax, rdx
        neg     rax
        CSWAP   S_X2, S_X3
        CSWAP   S_Z2, S_Z3

        LADD    S_A, S_X2, S_Z2
        LSQR    S_AA, S_A
        LSUB    S_B, S_X2, S_Z2
        LSQR    S_BB, S_B
        LSUB    S_E, S_AA, S_BB
        LADD    S_C, S_X3, S_Z3
        LSUB    S_D, S_X3, S_Z3
        LMUL    S_DA, S_D, S_A
        LMUL    S_CB, S_C, S_B
        LADD    S_T0, S_DA, S_CB
        LSQR    S_X3, S_T0
        LSUB    S_T1, S_DA, S_CB
        LSQR    S_T1, S_T1
        LMUL    S_Z3, S_X1, S_T1
        LMUL    S_X2, S_AA, S_BB
        lea     rdi, [rsp + S_T2]
        lea     rsi, [rsp + S_E]
        call    fe_mul_a24
        LADD    S_T2, S_AA, S_T2
        LMUL    S_Z2, S_E, S_T2

        sub     qword ptr [rsp + S_T], 1
        jnc     ladder

        mov     rax, [rsp + S_SWAP]
        neg     rax
        CSWAP   S_X2, S_X3
        CSWAP   S_Z2, S_Z3

        ; z2^(p-2) = z2^(2^255 - 21), ref10 addition chain
        LSQR    S_T0, S_Z2
        LSQRN   S_T1, S_T0, 2
        LMUL    S_T1, S_Z2, S_T1
        LMUL    S_T0, S_T0, S_T1
        LSQR    S_T2, S_T0
        LMUL    S_T1, S_T1, S_T2
        LSQRN   S_T2, S_T1, 5
        LMUL    S_T1, S_T2, S_T1
        LSQRN   S_T2, S_T1, 10
        LMUL    S_T2, S_T2, S_T1
        LSQRN   S_T3, S_T2, 20
        LMUL    S_T2, S_T3, S_T2
        LSQRN   S_T2, S_T2, 10
        LMUL    S_T1, S_T2, S_T1
        LSQRN   S_T2, S_T1, 50
        LMUL    S_T2, S_T2, S_T1
        LSQRN   S_T3, S_T2, 100
        LMUL    S_T2, S_T3, S_T2
        LSQRN   S_T2, S_T2, 50
        LMUL    S_T1, S_T2, S_T1
        LSQRN   S_T1, S_T1, 5
        LMUL    S_T1, S_T1, S_T0
        LMUL    S_T0, S_X2, S_T1

        ; canonical form: fold bit 255 twice (now < 2^255), then subtract p iff v + 19 >= 2^255
        mov     r8, [rsp + S_T0]
        mov     r9, [rsp + S_T0 + 8]
        mov     r10, [rsp + S_T0 + 16]
        mov     r11, [rsp + S_T0 + 24]
        REPT 2
        mov     rax, r11
        shr     rax, 63
        btr     r11, 63
        imul    rax, rax, 19
        add     r8, rax
        adc     r9, 0
        adc     r10, 0
        adc     r11, 0
        ENDM
        mov     r12, r8
        mov     r13, r9
        mov     r14, r10
        mov     r15, r11
        add     r12, 19
        adc     r13, 0
        adc     r14, 0
        adc     r15, 0
        btr     r15, 63
        cmovc   r8, r12
        cmovc   r9, r13
        cmovc   r10, r14
        cmovc   r11, r15
        mov     rcx, [rsp + S_OUT]
        mov     [rcx], r8
        mov     [rcx+8], r9
        mov     [rcx+16], r10
        mov     [rcx+24], r11
        or      r8, r9
        or      r10, r11
        or      r8, r10
        xor     eax, eax
        test    r8, r8
        setz    al
        neg     eax

        ; the frame holds the clamped scalar and every intermediate: wipe it
        lea     rdi, [rsp]
        mov     ecx, S_OUT
        mov     r12d, eax
        xor     eax, eax
        rep stosb
        mov     eax, r12d
        add     rsp, FRAMESZ
        pop     r15
        pop     r14
        pop     r13
        pop     r12
        pop     rsi
        pop     rdi
        pop     rbp
        pop     rbx
        ret
cr_x25519 ENDP

; cr_x25519_base(rcx = out[32], rdx = scalar[32]) -> eax as cr_x25519. Public key = scalar * 9.
cr_x25519_base PROC
        lea     r8, basepoint
        jmp     cr_x25519
cr_x25519_base ENDP

END
