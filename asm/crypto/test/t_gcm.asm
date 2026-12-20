; Known-answer tests: AES-256-GCM (GCM spec test cases 13-18, plus Node-generated KATs that cover the
; 8-block bulk path and every tail shape), open() rejection of tampered ct/tag/ad, round trips.
OPTION PROC:PRIVATE
INCLUDE ..\crypto.inc

PUBLIC test_gcm
PUBLIC t_memeq

EXTERN t_expect:PROC
EXTERN t_check:PROC
EXTERN t_unhex:PROC
EXTERN t_scratch:BYTE

.data
z_hex   db 0
k_zero  db "0000000000000000000000000000000000000000000000000000000000000000", 0
k_15    db "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308", 0
iv_zero db "000000000000000000000000", 0
iv_15   db "cafebabefacedbaddecaf888", 0
iv_17   db "cafebabefacedbad", 0
iv_18   db "9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728"
        db "c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b", 0
ad_16   db "feedfacedeadbeeffeedfacedeadbeefabaddad2", 0
p_14    db "00000000000000000000000000000000", 0
p_15    db "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        db "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255", 0
p_16    db "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        db "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39", 0
c_13    db "530f8afbc74536b9a963b4f1c4cb738b", 0
c_14    db "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919", 0
c_15    db "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
        db "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad"
        db "b094dac5d93471bdec1a502270e3cc6c", 0
c_16    db "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
        db "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
        db "76fc6ece0f4e1768cddf8853bb2d551b", 0
c_17    db "c3762df1ca787d32ae47c13bf19844cbaf1ae14d0b976afac52ff7d79bba9de0"
        db "feb582d33934a4f0954cc2363bc73f7862ac430e64abe499f47c9b1f"
        db "3a337dbf46a792c45e454913fe2ea8f2", 0
c_18    db "5a8def2f0c9e53f1f75d7853659e2a20eeb2b22aafde6419a058ab4f6f746bf4"
        db "0fc0c3b780f244452da3ebf1c5d82cdea2418997200ef82e44ae7e3f"
        db "a44a8266ee1c8eb0c8b5d4cf5ae9f19a", 0

n_13    db "gcm tc13 (empty)", 0
n_14    db "gcm tc14 (one zero block)", 0
n_15    db "gcm tc15 (4 blocks)", 0
n_16    db "gcm tc16 (ad, 60-byte pt)", 0
n_17    db "gcm tc17 (64-bit iv)", 0
n_18    db "gcm tc18 (480-bit iv)", 0
n_open  db "  ...open recovers plaintext", 0

; name, key, iv, ad, pt, ct||tag
tcs     dq n_13, k_zero, iv_zero, z_hex, z_hex, c_13
        dq n_14, k_zero, iv_zero, z_hex, p_14, c_14
        dq n_15, k_15, iv_15, z_hex, p_15, c_15
        dq n_16, k_15, iv_15, ad_16, p_16, c_16
        dq n_17, k_15, iv_17, ad_16, p_16, c_17
        dq n_18, k_15, iv_18, ad_16, p_16, c_18
NTCS    EQU 6

nl_0    db "gcm kat len 0, ad 32", 0
nl_1    db "gcm kat len 1", 0
nl_15   db "gcm kat len 15", 0
nl_16   db "gcm kat len 16", 0
nl_17   db "gcm kat len 17, ad 32", 0
nl_128  db "gcm kat len 128 (one bulk batch)", 0
nl_129  db "gcm kat len 129, ad 32", 0
nl_255  db "gcm kat len 255 (bulk + 7 blocks + 15)", 0
nl_4096 db "gcm kat len 4096", 0
nl_max  db "gcm kat len 65519 (max record)", 0
xl_0    db "ae144ea2312ecdc6855e4c6eda1a45715234b670a1a632b98f90127906b06d6c", 0
xl_1    db "c4329f7608798d1f542c0898b4b94c6c1b239e9858ca6b567f01be09ac55eadc", 0
xl_15   db "3997160bd22528eab9f2d185a66411a6eb85f2c9b12c241adf257f6917906d90", 0
xl_16   db "3660cbac1485d9adddba359744916c4690b119af3cc83aef6efcbace34f6fdfa", 0
xl_17   db "ef45e21b5bfc751ef3aed3a77729cce6afd8328968eeb046537cbe662f135f94", 0
xl_128  db "1b54b377ae4da8b49be5e373b663b33556bead94780f3b5b2961ec5218b2bace", 0
xl_129  db "1c8bd74a973b4475581595f8b0b235f9e1aeeb0f1af26ac1d93a7772e1f5b0c5", 0
xl_255  db "124d5cd1c88ae5b11daaf3398dfd0cf619695bbc28c98a622f5878c825529a2d", 0
xl_4096 db "d0be230a128127fcc836de77a86b767d5f2e121d9921d3e7d7cfc2963e325d20", 0
xl_max  db "98e2ee14c3f54f52eb7f7b3f21bd54ce46383cafbc568c2cd93789c637390766", 0
n_rt    db "  ...open round trip (separate buffer + in place)", 0
n_ip    db "  ...seal in place (out == pt) matches", 0
n_t_ct  db "gcm open rejects flipped ciphertext bit (and wipes output)", 0
n_t_tag db "gcm open rejects flipped tag bit", 0
n_t_ad  db "gcm open rejects flipped ad bit", 0
n_t_n   db "gcm open rejects wrong nonce", 0
n_t_sh  db "gcm open rejects ctlen < 16", 0

; len, ad length, name, sha256(ct || tag)
lkats   dq 0, 32, nl_0, xl_0
        dq 1, 0, nl_1, xl_1
        dq 15, 0, nl_15, xl_15
        dq 16, 0, nl_16, xl_16
        dq 17, 32, nl_17, xl_17
        dq 128, 0, nl_128, xl_128
        dq 129, 32, nl_129, xl_129
        dq 255, 0, nl_255, xl_255
        dq 4096, 0, nl_4096, xl_4096
        dq 65519, 0, nl_max, xl_max
NLKATS  EQU 10

NONCE_N EQU 0102030405060708h

.data?
ALIGN 16
gctx    db CR_GCM_CTX_SIZE dup(?)
kbuf    db 32 dup(?)
ivbuf   db 64 dup(?)
adbuf   db 64 dup(?)
pbuf    db 64 dup(?)
obuf    db 96 dup(?)
dig     db 32 dup(?)
bufb    db 65536 dup(?)
bufc    db 65536 dup(?)
ivlen   dq ?
adlen   dq ?
plen    dq ?

.code

; t_memeq(rcx = a, rdx = b, r8 = len) -> eax = 1 if equal.
t_memeq PROC
        xor     eax, eax
        xor     r9d, r9d
@@:     cmp     r9, r8
        jae     @F
        mov     r10b, [rcx + r9]
        xor     r10b, [rdx + r9]
        or      al, r10b
        inc     r9
        jmp     @B
@@:     test    al, al
        sete    al
        movzx   eax, al
        ret
t_memeq ENDP

; Seal: rbx = pt len, r12 = ad len, ad = adbuf, pt = t_scratch, out = bufb (Noise nonce NONCE_N).
seal_b PROC FRAME
        sub     rsp, 72
        .allocstack 72
        .endprolog
        lea     rcx, gctx
        mov     rdx, NONCE_N
        lea     r8, adbuf
        mov     r9, r12
        lea     rax, t_scratch
        mov     [rsp+32], rax
        mov     [rsp+40], rbx
        lea     rax, bufb
        mov     [rsp+48], rax
        call    cr_gcm_seal
        add     rsp, 72
        ret
seal_b ENDP

; Open bufb (rbx + 16 bytes) into bufc with ad = adbuf[0..r12), nonce rdx -> rax.
open_b PROC FRAME
        sub     rsp, 72
        .allocstack 72
        .endprolog
        lea     rcx, gctx
        lea     r8, adbuf
        mov     r9, r12
        lea     rax, bufb
        mov     [rsp+32], rax
        lea     rax, [rbx + 16]
        mov     [rsp+40], rax
        lea     rax, bufc
        mov     [rsp+48], rax
        call    cr_gcm_open
        add     rsp, 72
        ret
open_b ENDP

test_gcm PROC FRAME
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
        sub     rsp, 80
        .allocstack 80
        .endprolog

        ; --- GCM spec test cases via the arbitrary-IV entry points
        lea     rsi, tcs
        mov     r13d, NTCS
tcl:    lea     rcx, kbuf
        mov     rdx, [rsi+8]
        call    t_unhex
        lea     rcx, ivbuf
        mov     rdx, [rsi+16]
        call    t_unhex
        mov     ivlen, rax
        lea     rcx, adbuf
        mov     rdx, [rsi+24]
        call    t_unhex
        mov     adlen, rax
        lea     rcx, pbuf
        mov     rdx, [rsi+32]
        call    t_unhex
        mov     plen, rax
        lea     rcx, gctx
        lea     rdx, kbuf
        call    cr_gcm_init
        lea     rcx, gctx
        lea     rdx, ivbuf
        mov     r8, ivlen
        lea     r9, adbuf
        mov     rax, adlen
        mov     [rsp+32], rax
        lea     rax, pbuf
        mov     [rsp+40], rax
        mov     rax, plen
        mov     [rsp+48], rax
        lea     rax, obuf
        mov     [rsp+56], rax
        call    cr_gcm_seal_iv
        mov     rcx, [rsi]
        lea     rdx, obuf
        mov     r8, [rsi+40]
        call    t_expect
        ; open the expected output back (in place) and compare with the plaintext
        lea     rcx, gctx
        lea     rdx, ivbuf
        mov     r8, ivlen
        lea     r9, adbuf
        mov     rax, adlen
        mov     [rsp+32], rax
        lea     rax, obuf
        mov     [rsp+40], rax
        mov     rax, plen
        add     rax, 16
        mov     [rsp+48], rax
        lea     rax, obuf
        mov     [rsp+56], rax
        call    cr_gcm_open_iv
        xor     ebx, ebx
        cmp     rax, plen
        jne     @F
        lea     rcx, obuf
        lea     rdx, pbuf
        mov     r8, plen
        call    t_memeq
        mov     ebx, eax
@@:     lea     rcx, n_open
        mov     edx, ebx
        call    t_check
        add     rsi, 48
        dec     r13d
        jnz     tcl

        ; --- Noise-nonce KATs: key[i] = 3i+1, pt[i] = 7i+3, ad[i] = 5i+9
        lea     rdi, kbuf
        lea     r8, adbuf
        xor     ecx, ecx
@@:     lea     eax, [rcx + rcx*2 + 1]
        mov     [rdi + rcx], al
        lea     eax, [rcx + rcx*4 + 9]
        mov     [r8 + rcx], al
        inc     ecx
        cmp     ecx, 32
        jb      @B
        lea     rdi, t_scratch
        xor     ecx, ecx
@@:     lea     eax, [rcx*8 + 3]
        sub     eax, ecx
        mov     [rdi + rcx], al
        inc     ecx
        cmp     ecx, 65536
        jb      @B
        lea     rcx, gctx
        lea     rdx, kbuf
        call    cr_gcm_init

        lea     rsi, lkats
        mov     r13d, NLKATS
lkl:    mov     rbx, [rsi]
        mov     r12, [rsi+8]
        call    seal_b
        lea     rcx, bufb
        lea     rdx, [rbx + 16]
        lea     r8, dig
        call    cr_sha256
        mov     rcx, [rsi+16]
        lea     rdx, dig
        mov     r8, [rsi+24]
        call    t_expect
        ; open into a separate buffer
        mov     rdx, NONCE_N
        call    open_b
        xor     edi, edi
        cmp     rax, rbx
        jne     rtd
        lea     rcx, bufc
        lea     rdx, t_scratch
        mov     r8, rbx
        call    t_memeq
        test    eax, eax
        jz      rtd
        ; open in place
        lea     rcx, gctx
        mov     rdx, NONCE_N
        lea     r8, adbuf
        mov     r9, r12
        lea     rax, bufb
        mov     [rsp+32], rax
        lea     rax, [rbx + 16]
        mov     [rsp+40], rax
        lea     rax, bufb
        mov     [rsp+48], rax
        call    cr_gcm_open
        cmp     rax, rbx
        jne     rtd
        lea     rcx, bufb
        lea     rdx, t_scratch
        mov     r8, rbx
        call    t_memeq
        mov     edi, eax
rtd:    lea     rcx, n_rt
        mov     edx, edi
        call    t_check
        ; seal in place (out == pt) must give the same KAT
        lea     rdi, bufc
        mov     r8, rsi
        lea     rsi, t_scratch
        mov     rcx, rbx
        rep movsb
        mov     rsi, r8
        lea     rcx, gctx
        mov     rdx, NONCE_N
        lea     r8, adbuf
        mov     r9, r12
        lea     rax, bufc
        mov     [rsp+32], rax
        mov     [rsp+40], rbx
        mov     [rsp+48], rax
        call    cr_gcm_seal
        lea     rcx, bufc
        lea     rdx, [rbx + 16]
        lea     r8, dig
        call    cr_sha256
        lea     rcx, n_ip
        lea     rdx, dig
        mov     r8, [rsi+24]
        call    t_expect
        add     rsi, 32
        dec     r13d
        jnz     lkl

        ; --- tampering, on a 129-byte message with 32 bytes of ad
        mov     ebx, 129
        mov     r12d, 32
        call    seal_b
        xor     byte ptr bufb[70], 10h
        lea     rdi, bufc
        mov     ecx, 129
        mov     al, 0aah
        rep stosb
        mov     rdx, NONCE_N
        call    open_b
        ; must fail and leave no plaintext behind
        xor     edi, edi
        cmp     rax, -1
        jne     @F
        lea     rcx, bufc
        xor     eax, eax
        mov     r8d, 129
        xor     r9d, r9d
zl:     or      al, [rcx + r9]
        inc     r9
        cmp     r9, r8
        jb      zl
        test    al, al
        sete    dil
@@:     lea     rcx, n_t_ct
        mov     edx, edi
        call    t_check
        xor     byte ptr bufb[70], 10h

        xor     byte ptr bufb[129 + 15], 80h
        mov     rdx, NONCE_N
        call    open_b
        xor     edx, edx
        cmp     rax, -1
        sete    dl
        lea     rcx, n_t_tag
        call    t_check
        xor     byte ptr bufb[129 + 15], 80h

        xor     byte ptr adbuf[31], 01h
        mov     rdx, NONCE_N
        call    open_b
        xor     edx, edx
        cmp     rax, -1
        sete    dl
        lea     rcx, n_t_ad
        call    t_check
        xor     byte ptr adbuf[31], 01h

        mov     rdx, NONCE_N + 1
        call    open_b
        xor     edx, edx
        cmp     rax, -1
        sete    dl
        lea     rcx, n_t_n
        call    t_check

        mov     rbx, -1
        mov     rdx, NONCE_N
        call    open_b
        xor     edx, edx
        cmp     rax, -1
        sete    dl
        lea     rcx, n_t_sh
        call    t_check

        add     rsp, 80
        pop     r13
        pop     r12
        pop     rdi
        pop     rsi
        pop     rbx
        ret
test_gcm ENDP

END
