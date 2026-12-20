; Known-answer tests: X25519 (RFC 7748 sections 5.2 and 6.1), iterated test, edge inputs.
OPTION PROC:PRIVATE
INCLUDE ..\crypto.inc

PUBLIC test_x25519

EXTERN t_expect:PROC
EXTERN t_check:PROC
EXTERN t_unhex:PROC
EXTERN t_long:DWORD

.data
k_v1    db "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", 0
u_v1    db "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", 0
x_v1    db "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552", 0
k_v2    db "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d", 0
u_v2    db "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493", 0
x_v2    db "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957", 0
x_it1   db "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079", 0
x_it1k  db "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51", 0
x_it1m  db "7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424", 0
k_a     db "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", 0
x_apub  db "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", 0
k_b     db "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", 0
x_bpub  db "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", 0
x_ss    db "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", 0
u_nc    db "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", 0
x_nc    db "359668d79a67267a57ffef8f0f4a9882a7c0e3122cb1999c5626346383f9f811", 0
u_lo    db "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 0

n_v1    db "x25519 rfc7748 5.2 vector 1", 0
n_v2    db "x25519 rfc7748 5.2 vector 2 (u bit 255 set)", 0
n_it1   db "x25519 iterated x1", 0
n_it1k  db "x25519 iterated x1,000", 0
n_it1m  db "x25519 iterated x1,000,000 (--long)", 0
n_apub  db "x25519 rfc7748 6.1 alice public (base point)", 0
n_bpub  db "x25519 rfc7748 6.1 bob public (base point)", 0
n_ssa   db "x25519 rfc7748 6.1 shared secret (alice side)", 0
n_ssb   db "x25519 rfc7748 6.1 shared secret (bob side)", 0
n_nc    db "x25519 non-canonical u = 2^255 - 1", 0
n_lo    db "x25519 low-order u (= p + 1) -> all-zero output, returns -1", 0
n_ok    db "x25519 returns 0 for a normal output", 0
n_scl   db "x25519 leaves the caller's scalar unclamped", 0

.data?
ALIGN 16
kb      db 32 dup(?)
ub      db 32 dup(?)
ob      db 32 dup(?)
ka      db 32 dup(?)
kbb     db 32 dup(?)
pa      db 32 dup(?)
pb      db 32 dup(?)
ik      db 32 dup(?)
iu      db 32 dup(?)

; ob = X25519(kb, ub), both given as hex, compared with hex x
XKAT MACRO kh, uh, xh, nm
        lea     rcx, kb
        lea     rdx, kh
        call    t_unhex
        lea     rcx, ub
        lea     rdx, uh
        call    t_unhex
        lea     rcx, ob
        lea     rdx, kb
        lea     r8, ub
        call    cr_x25519
        lea     rcx, nm
        lea     rdx, ob
        lea     r8, xh
        call    t_expect
ENDM

.code

; Iterate k, u = X25519(k, u), k for rbx rounds starting from k = u = 9; result in ik.
iterate PROC FRAME
        sub     rsp, 40
        .allocstack 40
        .endprolog
        xor     eax, eax
        mov     ecx, 4
        lea     rdx, ik
        lea     r8, iu
@@:     mov     [rdx + rcx*8 - 8], rax
        mov     [r8 + rcx*8 - 8], rax
        loop    @B
        mov     byte ptr [rdx], 9
        mov     byte ptr [r8], 9
itl:    lea     rcx, ob
        lea     rdx, ik
        lea     r8, iu
        call    cr_x25519
        vmovdqu ymm0, YMMWORD PTR ik
        vmovdqu YMMWORD PTR iu, ymm0
        vmovdqu ymm0, YMMWORD PTR ob
        vmovdqu YMMWORD PTR ik, ymm0
        vzeroupper
        dec     rbx
        jnz     itl
        add     rsp, 40
        ret
iterate ENDP

test_x25519 PROC FRAME
        push    rbx
        .pushreg rbx
        push    rsi
        .pushreg rsi
        sub     rsp, 40
        .allocstack 40
        .endprolog

        XKAT    k_v1, u_v1, x_v1, n_v1
        XKAT    k_v2, u_v2, x_v2, n_v2
        XKAT    k_a, u_nc, x_nc, n_nc

        mov     ebx, 1
        call    iterate
        lea     rcx, n_it1
        lea     rdx, ik
        lea     r8, x_it1
        call    t_expect
        mov     ebx, 1000
        call    iterate
        lea     rcx, n_it1k
        lea     rdx, ik
        lea     r8, x_it1k
        call    t_expect
        cmp     t_long, 0
        je      @F
        mov     ebx, 1000000
        call    iterate
        lea     rcx, n_it1m
        lea     rdx, ik
        lea     r8, x_it1m
        call    t_expect
@@:
        lea     rcx, ka
        lea     rdx, k_a
        call    t_unhex
        lea     rcx, kbb
        lea     rdx, k_b
        call    t_unhex
        lea     rcx, pa
        lea     rdx, ka
        call    cr_x25519_base
        lea     rcx, n_apub
        lea     rdx, pa
        lea     r8, x_apub
        call    t_expect
        lea     rcx, pb
        lea     rdx, kbb
        call    cr_x25519_base
        lea     rcx, n_bpub
        lea     rdx, pb
        lea     r8, x_bpub
        call    t_expect
        lea     rcx, ob
        lea     rdx, ka
        lea     r8, pb
        call    cr_x25519
        mov     esi, eax
        lea     rcx, n_ssa
        lea     rdx, ob
        lea     r8, x_ss
        call    t_expect
        xor     edx, edx
        test    esi, esi
        setz    dl
        lea     rcx, n_ok
        call    t_check
        lea     rcx, ob
        lea     rdx, kbb
        lea     r8, pa
        call    cr_x25519
        lea     rcx, n_ssb
        lea     rdx, ob
        lea     r8, x_ss
        call    t_expect
        ; alice's key has low bits set (0x77): clamping must not have written through
        lea     rcx, n_scl
        lea     rdx, ka
        lea     r8, k_a
        call    t_expect

        lea     rcx, ub
        lea     rdx, u_lo
        call    t_unhex
        lea     rcx, ob
        lea     rdx, ka
        lea     r8, ub
        call    cr_x25519
        xor     edx, edx
        cmp     eax, -1
        jne     @F
        mov     rax, qword ptr ob
        or      rax, qword ptr ob + 8
        or      rax, qword ptr ob + 16
        or      rax, qword ptr ob + 24
        setz    dl
@@:     lea     rcx, n_lo
        call    t_check

        add     rsp, 40
        pop     rsi
        pop     rbx
        ret
test_x25519 ENDP

END
