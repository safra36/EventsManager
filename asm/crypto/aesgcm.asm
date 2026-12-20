; AES-256-GCM (NIST SP 800-38D) on AES-NI + PCLMULQDQ, AVX (VEX-128) encodings throughout.
; GHASH is computed in the bit-reflected POLYVAL domain (RFC 8452 appendix A): blocks are byte-reversed
; and multiplied by H' = mulX(bswap(H)) with the Montgomery-style dot product a*b*x^-128, which needs
; no per-multiply bit shifts. 8 blocks are aggregated per reduction using H'^1..H'^8.
; Context layout (CR_GCM_CTX, 368 bytes, no alignment requirement):
;   +0   AES-256 round keys rk0..rk14 (15 x 16)
;   +240 H'^1 .. H'^8 (8 x 16)
OPTION PROC:PRIVATE

PUBLIC cr_gcm_init
PUBLIC cr_gcm_seal
PUBLIC cr_gcm_open
PUBLIC cr_gcm_seal_iv
PUBLIC cr_gcm_open_iv

GCM_H   EQU 240

; parameter block passed to gcm_crypt (built on the caller's stack)
P_CTX   EQU 0
P_IV    EQU 8
P_IVLEN EQU 16
P_AD    EQU 24
P_ADLEN EQU 32
P_IN    EQU 40
P_LEN   EQU 48
P_OUT   EQU 56
P_DEC   EQU 64
P_NONCE EQU 72
P_SIZE  EQU 88

.const
ALIGN 16
bswap128 db 15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0
poly     dq 1, 0c200000000000000h
ctr_add  dd 1,0,0,0, 2,0,0,0, 3,0,0,0, 4,0,0,0, 5,0,0,0, 6,0,0,0, 7,0,0,0, 8,0,0,0
; 16 x FF then 16 x 00: loading 16 bytes at (tailmask + 16 - r) keeps the first r bytes
tailmask db 16 dup(0ffh), 16 dup(0)

; ---------------------------------------------------------------------------------------------
; POLYVAL dot product res = a * b * x^-128 (Gueron). t1..t4 are scratch, res may alias a or b.
GFMUL MACRO res, a, b, t1, t2, t3, t4
        vpclmulqdq t1, a, b, 00h
        vpclmulqdq t4, a, b, 11h
        vpclmulqdq t2, a, b, 10h
        vpclmulqdq t3, a, b, 01h
        vpxor   t2, t2, t3
        GFREDUCE res, t1, t4, t2, t3
ENDM

; Fold the 256-bit product lo/hi/mid into res. Clobbers lo, mid, t.
GFREDUCE MACRO res, lo, hi, mid, t
        vpslldq t, mid, 8
        vpsrldq mid, mid, 8
        vpxor   lo, lo, t
        vpxor   hi, hi, mid
        vpclmulqdq mid, lo, XMMWORD PTR [poly], 10h
        vpshufd t, lo, 4Eh
        vpxor   lo, mid, t
        vpclmulqdq mid, lo, XMMWORD PTR [poly], 10h
        vpshufd t, lo, 4Eh
        vpxor   lo, mid, t
        vpxor   res, lo, hi
ENDM

; AES-256 key schedule steps. A: new even key from prev even key and keygenassist word 3.
; B: new odd key from prev odd key and keygenassist word 2 (SubWord without rotation).
KEXP MACRO dst, kga, shuf
        vpshufd kga, kga, shuf
        vpslldq xmm4, dst, 4
        vpxor   dst, dst, xmm4
        vpslldq xmm4, xmm4, 4
        vpxor   dst, dst, xmm4
        vpslldq xmm4, xmm4, 4
        vpxor   dst, dst, xmm4
        vpxor   dst, dst, kga
ENDM

; Encrypt xmm0 in place with the schedule at rcx. Clobbers xmm1.
AES1 MACRO
        LOCAL r
        vpxor   xmm0, xmm0, XMMWORD PTR [rcx]
        r = 1
        REPT 13
        vaesenc xmm0, xmm0, XMMWORD PTR [rcx + r*16]
        r = r + 1
        ENDM
        vaesenclast xmm0, xmm0, XMMWORD PTR [rcx + 224]
ENDM

.code

; cr_gcm_init(rcx = ctx, rdx = key[32]). Expands the key and precomputes H'^1..H'^8.
cr_gcm_init PROC FRAME
        sub     rsp, 40
        .allocstack 40
        vmovdqa XMMWORD PTR [rsp], xmm6
        .savexmm128 xmm6, 0
        .endprolog
        vmovdqu xmm1, XMMWORD PTR [rdx]
        vmovdqu xmm3, XMMWORD PTR [rdx+16]
        vmovdqu XMMWORD PTR [rcx], xmm1
        vmovdqu XMMWORD PTR [rcx+16], xmm3
        rcon = 1
        i = 2
        REPT 6
        aeskeygenassist xmm2, xmm3, rcon
        KEXP    xmm1, xmm2, 0FFh
        vmovdqu XMMWORD PTR [rcx + i*16], xmm1
        aeskeygenassist xmm2, xmm1, 0
        KEXP    xmm3, xmm2, 0AAh
        vmovdqu XMMWORD PTR [rcx + i*16 + 16], xmm3
        rcon = rcon * 2
        i = i + 2
        ENDM
        aeskeygenassist xmm2, xmm3, 40h
        KEXP    xmm1, xmm2, 0FFh
        vmovdqu XMMWORD PTR [rcx + 224], xmm1

        vpxor   xmm0, xmm0, xmm0
        AES1
        ; H' = mulX_POLYVAL(bswap(H)): shift left one bit, fold bit 127 back with the polynomial
        vpshufb xmm0, xmm0, XMMWORD PTR [bswap128]
        vpshufd xmm2, xmm0, 0FFh
        vpsrad  xmm2, xmm2, 31
        vpand   xmm2, xmm2, XMMWORD PTR [poly]
        vpsrlq  xmm1, xmm0, 63
        vpsllq  xmm0, xmm0, 1
        vpslldq xmm1, xmm1, 8
        vpor    xmm0, xmm0, xmm1
        vpxor   xmm0, xmm0, xmm2
        vmovdqu XMMWORD PTR [rcx + GCM_H], xmm0
        vmovdqa xmm6, xmm0
        i = 1
        REPT 7
        GFMUL   xmm6, xmm6, xmm0, xmm1, xmm2, xmm3, xmm4
        vmovdqu XMMWORD PTR [rcx + GCM_H + i*16], xmm6
        i = i + 1
        ENDM
        vmovdqa xmm6, XMMWORD PTR [rsp]
        add     rsp, 40
        ret
cr_gcm_init ENDP

; ghash_n: Y = GHASH-update of n consecutive 16-byte blocks. Internal leaf.
; in: rcx = ctx, r10 = src, r11 = n (1..8), xmm10 = bswap mask, xmm11 = Y.
; out: xmm11 = Y, r10 = src + 16n. Clobbers rax, r11, xmm0-xmm5.
ghash_n PROC
        lea     rax, [r11 - 1]
        shl     rax, 4
        lea     rax, [rcx + GCM_H + rax]
        vmovdqu xmm0, XMMWORD PTR [r10]
        vpshufb xmm0, xmm0, xmm10
        vpxor   xmm0, xmm0, xmm11
        vmovdqu xmm1, XMMWORD PTR [rax]
        vpclmulqdq xmm2, xmm0, xmm1, 00h
        vpclmulqdq xmm3, xmm0, xmm1, 11h
        vpclmulqdq xmm4, xmm0, xmm1, 10h
        vpclmulqdq xmm5, xmm0, xmm1, 01h
        vpxor   xmm4, xmm4, xmm5
        add     r10, 16
gnl:    dec     r11
        jz      gnr
        sub     rax, 16
        vmovdqu xmm0, XMMWORD PTR [r10]
        vpshufb xmm0, xmm0, xmm10
        vmovdqu xmm1, XMMWORD PTR [rax]
        vpclmulqdq xmm5, xmm0, xmm1, 00h
        vpxor   xmm2, xmm2, xmm5
        vpclmulqdq xmm5, xmm0, xmm1, 11h
        vpxor   xmm3, xmm3, xmm5
        vpclmulqdq xmm5, xmm0, xmm1, 10h
        vpxor   xmm4, xmm4, xmm5
        vpclmulqdq xmm5, xmm0, xmm1, 01h
        vpxor   xmm4, xmm4, xmm5
        add     r10, 16
        jmp     gnl
gnr:    GFREDUCE xmm11, xmm2, xmm3, xmm4, xmm5
        ret
ghash_n ENDP

; ghash_data: GHASH-update of r14 bytes at r10, zero-padding the last block. Internal leaf.
; in: as ghash_n plus r15 = 16-byte scratch. Clobbers rax, r8, r10, r11, r14, xmm0-xmm5.
ghash_data PROC
gdl:    cmp     r14, 16
        jb      gdt
        mov     r11, r14
        shr     r11, 4
        cmp     r11, 8
        jbe     @F
        mov     r11d, 8
@@:     mov     rax, r11
        shl     rax, 4
        sub     r14, rax
        call    ghash_n
        jmp     gdl
gdt:    test    r14, r14
        jz      gdd
        vpxor   xmm0, xmm0, xmm0
        vmovdqu XMMWORD PTR [r15], xmm0
        xor     eax, eax
@@:     mov     r8b, [r10 + rax]
        mov     [r15 + rax], r8b
        inc     rax
        cmp     rax, r14
        jb      @B
        mov     r10, r15
        mov     r11d, 1
        call    ghash_n
gdd:    ret
ghash_data ENDP

; gcm_crypt(rcx = parameter block). Shared seal/open body -> eax = 0, or -1 if open's tag mismatched.
; Seal (P_DEC = 0): out = E(in) || tag. Open (P_DEC = 1): out = D(in), tag read from in + len.
gcm_crypt PROC FRAME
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
        push    r14
        .pushreg r14
        push    r15
        .pushreg r15
        sub     rsp, 224
        .allocstack 224
        vmovdqa XMMWORD PTR [rsp], xmm6
        .savexmm128 xmm6, 0
        vmovdqa XMMWORD PTR [rsp+16], xmm7
        .savexmm128 xmm7, 16
        vmovdqa XMMWORD PTR [rsp+32], xmm8
        .savexmm128 xmm8, 32
        vmovdqa XMMWORD PTR [rsp+48], xmm9
        .savexmm128 xmm9, 48
        vmovdqa XMMWORD PTR [rsp+64], xmm10
        .savexmm128 xmm10, 64
        vmovdqa XMMWORD PTR [rsp+80], xmm11
        .savexmm128 xmm11, 80
        vmovdqa XMMWORD PTR [rsp+96], xmm12
        .savexmm128 xmm12, 96
        vmovdqa XMMWORD PTR [rsp+112], xmm13
        .savexmm128 xmm13, 112
        vmovdqa XMMWORD PTR [rsp+128], xmm14
        .savexmm128 xmm14, 128
        vmovdqa XMMWORD PTR [rsp+144], xmm15
        .savexmm128 xmm15, 144
        .endprolog
        ; rsp+160: 64 bytes scratch (r15)
        mov     r12, rcx
        mov     rcx, [r12 + P_CTX]
        mov     rsi, [r12 + P_IN]
        mov     rdi, [r12 + P_OUT]
        mov     rbx, [r12 + P_LEN]
        mov     r13, [r12 + P_DEC]
        lea     r15, [rsp + 160]
        vmovdqa xmm10, XMMWORD PTR [bswap128]
        vpxor   xmm11, xmm11, xmm11

        ; J0: IV || 00000001 for 96-bit IVs, else GHASH(IV || 0^64 || be64(ivlen*8))
        mov     r10, [r12 + P_IV]
        mov     r14, [r12 + P_IVLEN]
        cmp     r14, 12
        jne     ivlong
        mov     rax, [r10]
        mov     [r15 + 32], rax
        mov     eax, [r10 + 8]
        mov     [r15 + 40], eax
        mov     dword ptr [r15 + 44], 01000000h
        vmovdqu xmm0, XMMWORD PTR [r15 + 32]
        jmp     ivdone
ivlong: call    ghash_data
        mov     rax, [r12 + P_IVLEN]
        shl     rax, 3
        bswap   rax
        mov     qword ptr [r15 + 32], 0
        mov     [r15 + 40], rax
        lea     r10, [r15 + 32]
        mov     r11d, 1
        call    ghash_n
        vpshufb xmm0, xmm11, xmm10
        vpxor   xmm11, xmm11, xmm11
ivdone: vpshufb xmm9, xmm0, xmm10
        AES1
        vmovdqa xmm12, xmm0

        mov     r10, [r12 + P_AD]
        mov     r14, [r12 + P_ADLEN]
        call    ghash_data

bulk:   cmp     rbx, 128
        jb      singles
        test    r13, r13
        jz      @F
        mov     r10, rsi
        mov     r11d, 8
        call    ghash_n
@@:     vmovdqu xmm8, XMMWORD PTR [rcx]
        k = 0
        REPT 8
        vpaddd  @CatStr(xmm, %k), xmm9, XMMWORD PTR [ctr_add + k*16]
        vpshufb @CatStr(xmm, %k), @CatStr(xmm, %k), xmm10
        vpxor   @CatStr(xmm, %k), @CatStr(xmm, %k), xmm8
        k = k + 1
        ENDM
        vpaddd  xmm9, xmm9, XMMWORD PTR [ctr_add + 7*16]
        r = 1
        REPT 13
        vmovdqu xmm8, XMMWORD PTR [rcx + r*16]
        k = 0
        REPT 8
        vaesenc @CatStr(xmm, %k), @CatStr(xmm, %k), xmm8
        k = k + 1
        ENDM
        r = r + 1
        ENDM
        vmovdqu xmm8, XMMWORD PTR [rcx + 224]
        k = 0
        REPT 8
        vaesenclast @CatStr(xmm, %k), @CatStr(xmm, %k), xmm8
        vpxor   @CatStr(xmm, %k), @CatStr(xmm, %k), XMMWORD PTR [rsi + k*16]
        vmovdqu XMMWORD PTR [rdi + k*16], @CatStr(xmm, %k)
        k = k + 1
        ENDM
        test    r13, r13
        jnz     @F
        mov     r10, rdi
        mov     r11d, 8
        call    ghash_n
@@:     add     rsi, 128
        add     rdi, 128
        sub     rbx, 128
        jmp     bulk

singles:
        cmp     rbx, 16
        jb      partial
        test    r13, r13
        jz      @F
        mov     r10, rsi
        mov     r11d, 1
        call    ghash_n
@@:     vpaddd  xmm9, xmm9, XMMWORD PTR [ctr_add]
        vpshufb xmm0, xmm9, xmm10
        AES1
        vpxor   xmm0, xmm0, XMMWORD PTR [rsi]
        vmovdqu XMMWORD PTR [rdi], xmm0
        test    r13, r13
        jnz     @F
        mov     r10, rdi
        mov     r11d, 1
        call    ghash_n
@@:     add     rsi, 16
        add     rdi, 16
        sub     rbx, 16
        jmp     singles

partial:
        test    rbx, rbx
        jz      lenblk
        ; r15+0: input tail zero-padded; r15+16: output tail masked to r bytes
        vpxor   xmm0, xmm0, xmm0
        vmovdqu XMMWORD PTR [r15], xmm0
        xor     eax, eax
@@:     mov     r8b, [rsi + rax]
        mov     [r15 + rax], r8b
        inc     rax
        cmp     rax, rbx
        jb      @B
        test    r13, r13
        jz      @F
        mov     r10, r15
        mov     r11d, 1
        call    ghash_n
@@:     vpaddd  xmm9, xmm9, XMMWORD PTR [ctr_add]
        vpshufb xmm0, xmm9, xmm10
        AES1
        vpxor   xmm0, xmm0, XMMWORD PTR [r15]
        lea     rax, tailmask + 16
        sub     rax, rbx
        vpand   xmm0, xmm0, XMMWORD PTR [rax]
        vmovdqu XMMWORD PTR [r15 + 16], xmm0
        xor     eax, eax
@@:     movzx   r8d, byte ptr [r15 + 16 + rax]
        mov     [rdi + rax], r8b
        inc     rax
        cmp     rax, rbx
        jb      @B
        add     rsi, rbx
        add     rdi, rbx
        test    r13, r13
        jnz     lenblk
        lea     r10, [r15 + 16]
        mov     r11d, 1
        call    ghash_n

lenblk: mov     rax, [r12 + P_ADLEN]
        shl     rax, 3
        bswap   rax
        mov     [r15 + 32], rax
        mov     rax, [r12 + P_LEN]
        shl     rax, 3
        bswap   rax
        mov     [r15 + 40], rax
        lea     r10, [r15 + 32]
        mov     r11d, 1
        call    ghash_n
        vpshufb xmm0, xmm11, xmm10
        vpxor   xmm0, xmm0, xmm12
        xor     eax, eax
        test    r13, r13
        jnz     verify
        vmovdqu XMMWORD PTR [rdi], xmm0
        jmp     done
verify: ; constant time: one 128-bit XOR and a flag test, no data-dependent exit
        vpxor   xmm0, xmm0, XMMWORD PTR [rsi]
        vptest  xmm0, xmm0
        jz      done
        mov     rdi, [r12 + P_OUT]
        mov     rcx, [r12 + P_LEN]
        xor     eax, eax
        rep stosb
        mov     eax, -1

done:   vpxor   xmm0, xmm0, xmm0
        vmovdqu XMMWORD PTR [r15], xmm0
        vmovdqu XMMWORD PTR [r15 + 16], xmm0
        vmovdqa xmm6, XMMWORD PTR [rsp]
        vmovdqa xmm7, XMMWORD PTR [rsp+16]
        vmovdqa xmm8, XMMWORD PTR [rsp+32]
        vmovdqa xmm9, XMMWORD PTR [rsp+48]
        vmovdqa xmm10, XMMWORD PTR [rsp+64]
        vmovdqa xmm11, XMMWORD PTR [rsp+80]
        vmovdqa xmm12, XMMWORD PTR [rsp+96]
        vmovdqa xmm13, XMMWORD PTR [rsp+112]
        vmovdqa xmm14, XMMWORD PTR [rsp+128]
        vmovdqa xmm15, XMMWORD PTR [rsp+144]
        add     rsp, 224
        pop     r15
        pop     r14
        pop     r13
        pop     r12
        pop     rdi
        pop     rsi
        pop     rbx
        ret
gcm_crypt ENDP

; Frame for the four public wrappers: parameter block at rsp+32, stack args at rsp+136+40...
WRAP_ENTER MACRO
        sub     rsp, 136
        .allocstack 136
        .endprolog
ENDM
ARG5    EQU <[rsp + 136 + 40]>
ARG6    EQU <[rsp + 136 + 48]>
ARG7    EQU <[rsp + 136 + 56]>
ARG8    EQU <[rsp + 136 + 64]>
PB      EQU 32

; Noise nonce: 4 zero bytes || be64(n), built in the block's nonce slot
NOISE_NONCE MACRO
        mov     [rsp + PB + P_CTX], rcx
        bswap   rdx
        mov     dword ptr [rsp + PB + P_NONCE], 0
        mov     [rsp + PB + P_NONCE + 4], rdx
        lea     rax, [rsp + PB + P_NONCE]
        mov     [rsp + PB + P_IV], rax
        mov     qword ptr [rsp + PB + P_IVLEN], 12
        mov     [rsp + PB + P_AD], r8
        mov     [rsp + PB + P_ADLEN], r9
ENDM

; cr_gcm_seal(rcx = ctx, rdx = n, r8 = ad, r9 = adlen, [5] = pt, [6] = ptlen, [7] = out) -> rax = ptlen + 16
cr_gcm_seal PROC FRAME
        WRAP_ENTER
        NOISE_NONCE
        mov     rax, ARG5
        mov     [rsp + PB + P_IN], rax
        mov     rax, ARG6
        mov     [rsp + PB + P_LEN], rax
        mov     rax, ARG7
        mov     [rsp + PB + P_OUT], rax
        mov     qword ptr [rsp + PB + P_DEC], 0
        lea     rcx, [rsp + PB]
        call    gcm_crypt
        mov     rax, [rsp + PB + P_LEN]
        add     rax, 16
        add     rsp, 136
        ret
cr_gcm_seal ENDP

; cr_gcm_open(rcx = ctx, rdx = n, r8 = ad, r9 = adlen, [5] = ct, [6] = ctlen, [7] = out) -> rax = ctlen - 16 or -1
cr_gcm_open PROC FRAME
        WRAP_ENTER
        NOISE_NONCE
        mov     rax, ARG5
        mov     [rsp + PB + P_IN], rax
        mov     rax, ARG7
        mov     [rsp + PB + P_OUT], rax
        mov     rax, ARG6
        jmp     open_common
cr_gcm_open ENDP

; cr_gcm_seal_iv(rcx = ctx, rdx = iv, r8 = ivlen, r9 = ad, [5] = adlen, [6] = pt, [7] = ptlen, [8] = out)
cr_gcm_seal_iv PROC FRAME
        WRAP_ENTER
        mov     [rsp + PB + P_CTX], rcx
        mov     [rsp + PB + P_IV], rdx
        mov     [rsp + PB + P_IVLEN], r8
        mov     [rsp + PB + P_AD], r9
        mov     rax, ARG5
        mov     [rsp + PB + P_ADLEN], rax
        mov     rax, ARG6
        mov     [rsp + PB + P_IN], rax
        mov     rax, ARG7
        mov     [rsp + PB + P_LEN], rax
        mov     rax, ARG8
        mov     [rsp + PB + P_OUT], rax
        mov     qword ptr [rsp + PB + P_DEC], 0
        lea     rcx, [rsp + PB]
        call    gcm_crypt
        mov     rax, [rsp + PB + P_LEN]
        add     rax, 16
        add     rsp, 136
        ret
cr_gcm_seal_iv ENDP

; cr_gcm_open_iv(rcx = ctx, rdx = iv, r8 = ivlen, r9 = ad, [5] = adlen, [6] = ct, [7] = ctlen, [8] = out)
cr_gcm_open_iv PROC FRAME
        WRAP_ENTER
        mov     [rsp + PB + P_CTX], rcx
        mov     [rsp + PB + P_IV], rdx
        mov     [rsp + PB + P_IVLEN], r8
        mov     [rsp + PB + P_AD], r9
        mov     rax, ARG5
        mov     [rsp + PB + P_ADLEN], rax
        mov     rax, ARG6
        mov     [rsp + PB + P_IN], rax
        mov     rax, ARG8
        mov     [rsp + PB + P_OUT], rax
        mov     rax, ARG7
        ; the shared tail of both open wrappers: rax = ctlen
open_common::
        sub     rax, 16
        jb      short_ct
        mov     [rsp + PB + P_LEN], rax
        mov     qword ptr [rsp + PB + P_DEC], 1
        lea     rcx, [rsp + PB]
        call    gcm_crypt
        test    eax, eax
        jnz     fail
        mov     rax, [rsp + PB + P_LEN]
        add     rsp, 136
        ret
short_ct:
fail:   mov     rax, -1
        add     rsp, 136
        ret
cr_gcm_open_iv ENDP

END
