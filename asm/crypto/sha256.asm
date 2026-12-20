; SHA-256 (FIPS 180-4) on SHA-NI. Incremental init/update/final plus a one-shot helper.
; Context layout (CR_SHA256_CTX, 112 bytes, no alignment requirement):
;   +0  state  8 x u32 (a..h, native order)
;   +32 total  u64 bytes absorbed so far (buffer fill = total & 63)
;   +40 pad    8 bytes
;   +48 buf    64 bytes pending partial block
OPTION PROC:PRIVATE

PUBLIC cr_sha256_init
PUBLIC cr_sha256_update
PUBLIC cr_sha256_final
PUBLIC cr_sha256

.const
ALIGN 16
sha_k   dd 0428a2f98h, 071374491h, 0b5c0fbcfh, 0e9b5dba5h, 03956c25bh, 059f111f1h, 0923f82a4h, 0ab1c5ed5h
        dd 0d807aa98h, 012835b01h, 0243185beh, 0550c7dc3h, 072be5d74h, 080deb1feh, 09bdc06a7h, 0c19bf174h
        dd 0e49b69c1h, 0efbe4786h, 00fc19dc6h, 0240ca1cch, 02de92c6fh, 04a7484aah, 05cb0a9dch, 076f988dah
        dd 0983e5152h, 0a831c66dh, 0b00327c8h, 0bf597fc7h, 0c6e00bf3h, 0d5a79147h, 006ca6351h, 014292967h
        dd 027b70a85h, 02e1b2138h, 04d2c6dfch, 053380d13h, 0650a7354h, 0766a0abbh, 081c2c92eh, 092722c85h
        dd 0a2bfe8a1h, 0a81a664bh, 0c24b8b70h, 0c76c51a3h, 0d192e819h, 0d6990624h, 0f40e3585h, 0106aa070h
        dd 019a4c116h, 01e376c08h, 02748774ch, 034b0bcb5h, 0391c0cb3h, 04ed8aa4ah, 05b9cca4fh, 0682e6ff3h
        dd 0748f82eeh, 078a5636fh, 084c87814h, 08cc70208h, 090befffah, 0a4506cebh, 0bef9a3f7h, 0c67178f2h
sha_bswap dq 00405060700010203h, 00c0d0e0f08090a0bh
sha_iv  dd 06a09e667h, 0bb67ae85h, 03c6ef372h, 0a54ff53ah, 0510e527fh, 09b05688ch, 01f83d9abh, 05be0cd19h

; Four rounds with message schedule. cur holds W for these rounds; prv/nxt are the neighbouring
; schedule registers. m2: produce nxt's final W (groups 3..14). m1: start prv's next W (groups 1..12).
RND4 MACRO cur, prv, nxt, kidx, m2, m1
        movdqa  xmm0, cur
        paddd   xmm0, XMMWORD PTR [sha_k + kidx*16]
        sha256rnds2 xmm2, xmm1, xmm0
  IF m2
        movdqa  xmm7, cur
        palignr xmm7, prv, 4
        paddd   nxt, xmm7
        sha256msg2 nxt, cur
  ENDIF
        pshufd  xmm0, xmm0, 0Eh
        sha256rnds2 xmm1, xmm2, xmm0
  IF m1
        sha256msg1 prv, cur
  ENDIF
ENDM

LOADW MACRO reg, idx
        movdqu  reg, XMMWORD PTR [rdx + idx*16]
        pshufb  reg, xmm8
ENDM

.code

; sha256_blocks(rcx = state[8], rdx = data, r8 = block count > 0). Internal.
sha256_blocks PROC FRAME
        sub     rsp, 88
        .allocstack 88
        movdqa  [rsp], xmm6
        .savexmm128 xmm6, 0
        movdqa  [rsp+16], xmm7
        .savexmm128 xmm7, 16
        movdqa  [rsp+32], xmm8
        .savexmm128 xmm8, 32
        movdqa  [rsp+48], xmm9
        .savexmm128 xmm9, 48
        movdqa  [rsp+64], xmm10
        .savexmm128 xmm10, 64
        .endprolog

        ; SHA-NI wants the state split as ABEF / CDGH
        movdqu  xmm1, [rcx]
        movdqu  xmm2, [rcx+16]
        pshufd  xmm1, xmm1, 0B1h
        pshufd  xmm2, xmm2, 01Bh
        movdqa  xmm7, xmm1
        palignr xmm1, xmm2, 8
        pblendw xmm2, xmm7, 0F0h
        movdqa  xmm8, XMMWORD PTR [sha_bswap]

blk:    movdqa  xmm9, xmm1
        movdqa  xmm10, xmm2
        LOADW   xmm3, 0
        RND4    xmm3, xmm6, xmm4, 0, 0, 0
        LOADW   xmm4, 1
        RND4    xmm4, xmm3, xmm5, 1, 0, 1
        LOADW   xmm5, 2
        RND4    xmm5, xmm4, xmm6, 2, 0, 1
        LOADW   xmm6, 3
        RND4    xmm6, xmm5, xmm3, 3, 1, 1
        RND4    xmm3, xmm6, xmm4, 4, 1, 1
        RND4    xmm4, xmm3, xmm5, 5, 1, 1
        RND4    xmm5, xmm4, xmm6, 6, 1, 1
        RND4    xmm6, xmm5, xmm3, 7, 1, 1
        RND4    xmm3, xmm6, xmm4, 8, 1, 1
        RND4    xmm4, xmm3, xmm5, 9, 1, 1
        RND4    xmm5, xmm4, xmm6, 10, 1, 1
        RND4    xmm6, xmm5, xmm3, 11, 1, 1
        RND4    xmm3, xmm6, xmm4, 12, 1, 1
        RND4    xmm4, xmm3, xmm5, 13, 1, 0
        RND4    xmm5, xmm4, xmm6, 14, 1, 0
        RND4    xmm6, xmm5, xmm3, 15, 0, 0
        paddd   xmm1, xmm9
        paddd   xmm2, xmm10
        add     rdx, 64
        dec     r8
        jnz     blk

        pshufd  xmm1, xmm1, 01Bh
        pshufd  xmm2, xmm2, 0B1h
        movdqa  xmm7, xmm1
        pblendw xmm1, xmm2, 0F0h
        palignr xmm2, xmm7, 8
        movdqu  [rcx], xmm1
        movdqu  [rcx+16], xmm2

        movdqa  xmm6, [rsp]
        movdqa  xmm7, [rsp+16]
        movdqa  xmm8, [rsp+32]
        movdqa  xmm9, [rsp+48]
        movdqa  xmm10, [rsp+64]
        add     rsp, 88
        ret
sha256_blocks ENDP

; cr_sha256_init(rcx = ctx). Resets ctx to the empty message.
cr_sha256_init PROC
        movdqu  xmm0, XMMWORD PTR [sha_iv]
        movdqu  [rcx], xmm0
        movdqu  xmm0, XMMWORD PTR [sha_iv+16]
        movdqu  [rcx+16], xmm0
        mov     qword ptr [rcx+32], 0
        ret
cr_sha256_init ENDP

; cr_sha256_update(rcx = ctx, rdx = data, r8 = len). Any len, any split.
cr_sha256_update PROC FRAME
        push    rsi
        .pushreg rsi
        push    rdi
        .pushreg rdi
        push    rbx
        .pushreg rbx
        push    r12
        .pushreg r12
        push    r13
        .pushreg r13
        sub     rsp, 32
        .allocstack 32
        .endprolog
        mov     rbx, rcx
        mov     rsi, rdx
        mov     r12, r8
        mov     rax, [rbx+32]
        mov     r13, rax
        and     r13d, 63
        add     rax, r12
        mov     [rbx+32], rax
        test    r13, r13
        jz      bulk
        ; top up the pending partial block first
        mov     ecx, 64
        sub     rcx, r13
        lea     rdi, [rbx+48+r13]
        cmp     r12, rcx
        jb      tail
        sub     r12, rcx
        rep movsb
        mov     rcx, rbx
        lea     rdx, [rbx+48]
        mov     r8d, 1
        call    sha256_blocks
bulk:   mov     r8, r12
        shr     r8, 6
        jz      rest
        mov     rcx, rbx
        mov     rdx, rsi
        mov     rax, r8
        shl     rax, 6
        add     rsi, rax
        call    sha256_blocks
rest:   and     r12d, 63
        lea     rdi, [rbx+48]
tail:   mov     rcx, r12
        rep movsb
        add     rsp, 32
        pop     r13
        pop     r12
        pop     rbx
        pop     rdi
        pop     rsi
        ret
cr_sha256_update ENDP

; cr_sha256_final(rcx = ctx, rdx = out[32]). ctx must be re-initialised before reuse.
cr_sha256_final PROC FRAME
        push    rdi
        .pushreg rdi
        push    rbx
        .pushreg rbx
        push    r12
        .pushreg r12
        sub     rsp, 32
        .allocstack 32
        .endprolog
        mov     rbx, rcx
        mov     r12, rdx
        mov     rdx, [rbx+32]
        and     edx, 63
        mov     byte ptr [rbx+48+rdx], 80h
        inc     edx
        lea     rdi, [rbx+48+rdx]
        mov     ecx, 64
        sub     ecx, edx
        xor     eax, eax
        rep stosb
        cmp     edx, 56
        jbe     lenblk
        ; no room for the 8-byte length: flush and start an all-zero block
        mov     rcx, rbx
        lea     rdx, [rbx+48]
        mov     r8d, 1
        call    sha256_blocks
        lea     rdi, [rbx+48]
        mov     ecx, 56
        xor     eax, eax
        rep stosb
lenblk: mov     rax, [rbx+32]
        shl     rax, 3
        bswap   rax
        mov     [rbx+48+56], rax
        mov     rcx, rbx
        lea     rdx, [rbx+48]
        mov     r8d, 1
        call    sha256_blocks
        xor     ecx, ecx
outl:   mov     eax, [rbx+rcx*4]
        bswap   eax
        mov     [r12+rcx*4], eax
        inc     ecx
        cmp     ecx, 8
        jb      outl
        add     rsp, 32
        pop     r12
        pop     rbx
        pop     rdi
        ret
cr_sha256_final ENDP

; cr_sha256(rcx = data, rdx = len, r8 = out[32]). One-shot.
cr_sha256 PROC FRAME
        push    rbx
        .pushreg rbx
        push    rsi
        .pushreg rsi
        sub     rsp, 152
        .allocstack 152
        .endprolog
        ; ctx at rsp+32 (112 bytes)
        mov     rbx, r8
        mov     rsi, rcx
        mov     [rsp+144], rdx
        lea     rcx, [rsp+32]
        call    cr_sha256_init
        lea     rcx, [rsp+32]
        mov     rdx, rsi
        mov     r8, [rsp+144]
        call    cr_sha256_update
        lea     rcx, [rsp+32]
        mov     rdx, rbx
        call    cr_sha256_final
        add     rsp, 152
        pop     rsi
        pop     rbx
        ret
cr_sha256 ENDP

END
