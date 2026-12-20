; Noise_NNpsk0_25519_AESGCM_SHA256 (Noise rev 34) handshake state machine, split, and SPEC 3.4 records.
; Mirrors go/bus/handshake.go + noise.go (and the Node reference noise.js) step for step.
; Pure computation: the caller supplies the ephemeral private key (cr_random in production).
OPTION PROC:PRIVATE
INCLUDE crypto.inc

HS_CK   EQU CR_NOISE_HS_CK
HS_H    EQU CR_NOISE_HS_H
HS_EPRV EQU CR_NOISE_HS_EPRIV
HS_EPUB EQU CR_NOISE_HS_EPUB
HS_RE   EQU CR_NOISE_HS_RE
HS_PSK  EQU CR_NOISE_HS_PSK
HS_N    EQU CR_NOISE_HS_N
HS_GCM  EQU CR_NOISE_HS_GCM
CS_N    EQU CR_NOISE_CS_N

.const
; exactly 32 bytes, so it is used as h directly instead of being hashed
protoname   db "Noise_NNpsk0_25519_AESGCM_SHA256"

.code

; hash2(rcx = out[32], rdx = a[32], r8 = b, r9 = blen): out = SHA-256(a || b). out may alias a.
hash2 PROC FRAME
        push    rbx
        .pushreg rbx
        push    rsi
        .pushreg rsi
        push    rdi
        .pushreg rdi
        sub     rsp, 160
        .allocstack 160
        .endprolog
        ; ctx at rsp+32
        mov     rbx, rcx
        mov     rsi, r8
        mov     rdi, r9
        mov     [rsp+152], rdx
        lea     rcx, [rsp+32]
        call    cr_sha256_init
        lea     rcx, [rsp+32]
        mov     rdx, [rsp+152]
        mov     r8d, 32
        call    cr_sha256_update
        lea     rcx, [rsp+32]
        mov     rdx, rsi
        mov     r8, rdi
        call    cr_sha256_update
        lea     rcx, [rsp+32]
        mov     rdx, rbx
        call    cr_sha256_final
        add     rsp, 160
        pop     rdi
        pop     rsi
        pop     rbx
        ret
hash2 ENDP

; mix_hash(rcx = hs, rdx = data, r8 = len): h = SHA-256(h || data).
mix_hash PROC
        mov     r9, r8
        mov     r8, rdx
        lea     rcx, [rcx + HS_H]
        mov     rdx, rcx
        jmp     hash2
mix_hash ENDP

; mix_key(rcx = hs, rdx = ikm, r8 = len): (ck, k) = HKDF(ck, ikm, 2), n = 0.
mix_key PROC FRAME
        push    rbx
        .pushreg rbx
        sub     rsp, 80
        .allocstack 80
        .endprolog
        ; k at rsp+48
        mov     rbx, rcx
        mov     r9, rcx
        lea     rax, [rsp+48]
        mov     [rsp+32], rax
        mov     qword ptr [rsp+40], 0
        call    cr_hkdf
        lea     rcx, [rbx + HS_GCM]
        lea     rdx, [rsp+48]
        call    cr_gcm_init
        mov     qword ptr [rbx + HS_N], 0
        lea     rcx, [rsp+48]
        mov     edx, 32
        call    cr_wipe
        add     rsp, 80
        pop     rbx
        ret
mix_key ENDP

; mix_key_and_hash(rcx = hs, rdx = ikm, r8 = len): (ck, th, k) = HKDF(ck, ikm, 3), MixHash(th), n = 0.
mix_key_and_hash PROC FRAME
        push    rbx
        .pushreg rbx
        sub     rsp, 112
        .allocstack 112
        .endprolog
        ; th at rsp+48, k at rsp+80
        mov     rbx, rcx
        mov     r9, rcx
        lea     rax, [rsp+48]
        mov     [rsp+32], rax
        lea     rax, [rsp+80]
        mov     [rsp+40], rax
        call    cr_hkdf
        mov     rcx, rbx
        lea     rdx, [rsp+48]
        mov     r8d, 32
        call    mix_hash
        lea     rcx, [rbx + HS_GCM]
        lea     rdx, [rsp+80]
        call    cr_gcm_init
        mov     qword ptr [rbx + HS_N], 0
        lea     rcx, [rsp+48]
        mov     edx, 64
        call    cr_wipe
        add     rsp, 112
        pop     rbx
        ret
mix_key_and_hash ENDP

; encrypt_and_hash(rcx = hs, rdx = pt, r8 = plen, r9 = out) -> rax = plen + 16. ad = h, n++.
encrypt_and_hash PROC FRAME
        push    rbx
        .pushreg rbx
        push    rsi
        .pushreg rsi
        push    rdi
        .pushreg rdi
        sub     rsp, 64
        .allocstack 64
        .endprolog
        mov     rbx, rcx
        mov     rsi, r9
        mov     [rsp+32], rdx
        mov     [rsp+40], r8
        mov     [rsp+48], r9
        lea     rcx, [rbx + HS_GCM]
        mov     rdx, [rbx + HS_N]
        lea     r8, [rbx + HS_H]
        mov     r9d, 32
        call    cr_gcm_seal
        mov     rdi, rax
        inc     qword ptr [rbx + HS_N]
        mov     rcx, rbx
        mov     rdx, rsi
        mov     r8, rdi
        call    mix_hash
        mov     rax, rdi
        add     rsp, 64
        pop     rdi
        pop     rsi
        pop     rbx
        ret
encrypt_and_hash ENDP

; decrypt_and_hash(rcx = hs, rdx = ct, r8 = ctlen, r9 = out) -> rax = ctlen - 16, or -1.
; The next h is computed from ct before opening, so out may overwrite ct in place.
decrypt_and_hash PROC FRAME
        push    rbx
        .pushreg rbx
        push    rsi
        .pushreg rsi
        push    rdi
        .pushreg rdi
        push    r12
        .pushreg r12
        sub     rsp, 104
        .allocstack 104
        .endprolog
        ; new h at rsp+64
        mov     rbx, rcx
        mov     rsi, rdx
        mov     rdi, r8
        mov     r12, r9
        lea     rcx, [rsp+64]
        lea     rdx, [rbx + HS_H]
        mov     r8, rsi
        mov     r9, rdi
        call    hash2
        lea     rcx, [rbx + HS_GCM]
        mov     rdx, [rbx + HS_N]
        lea     r8, [rbx + HS_H]
        mov     r9d, 32
        mov     [rsp+32], rsi
        mov     [rsp+40], rdi
        mov     [rsp+48], r12
        call    cr_gcm_open
        cmp     rax, -1
        je      dfail
        inc     qword ptr [rbx + HS_N]
        vmovdqu ymm0, YMMWORD PTR [rsp+64]
        vmovdqu YMMWORD PTR [rbx + HS_H], ymm0
        vzeroupper
dfail:  add     rsp, 104
        pop     r12
        pop     rdi
        pop     rsi
        pop     rbx
        ret
decrypt_and_hash ENDP

; write_e(rcx = hs, rdx = out[32]): out = e.pub; MixHash(e.pub); MixKey(e.pub) (psk rule).
write_e PROC FRAME
        push    rbx
        .pushreg rbx
        sub     rsp, 32
        .allocstack 32
        .endprolog
        mov     rbx, rcx
        vmovdqu ymm0, YMMWORD PTR [rbx + HS_EPUB]
        vmovdqu YMMWORD PTR [rdx], ymm0
        vzeroupper
        lea     rdx, [rbx + HS_EPUB]
        mov     r8d, 32
        call    mix_hash
        mov     rcx, rbx
        lea     rdx, [rbx + HS_EPUB]
        mov     r8d, 32
        call    mix_key
        add     rsp, 32
        pop     rbx
        ret
write_e ENDP

; read_e(rcx = hs, rdx = msg): re = msg[0..32); MixHash(re); MixKey(re).
read_e PROC FRAME
        push    rbx
        .pushreg rbx
        sub     rsp, 32
        .allocstack 32
        .endprolog
        mov     rbx, rcx
        vmovdqu ymm0, YMMWORD PTR [rdx]
        vmovdqu YMMWORD PTR [rbx + HS_RE], ymm0
        vzeroupper
        lea     rdx, [rbx + HS_RE]
        mov     r8d, 32
        call    mix_hash
        mov     rcx, rbx
        lea     rdx, [rbx + HS_RE]
        mov     r8d, 32
        call    mix_key
        add     rsp, 32
        pop     rbx
        ret
read_e ENDP

; ee(rcx = hs) -> eax = 0, or -1 if DH(e, re) is all zero (low-order re; Go/Node reject it too).
ee PROC FRAME
        push    rbx
        .pushreg rbx
        push    rsi
        .pushreg rsi
        sub     rsp, 72
        .allocstack 72
        .endprolog
        ; dh at rsp+32
        mov     rbx, rcx
        lea     rcx, [rsp+32]
        lea     rdx, [rbx + HS_EPRV]
        lea     r8, [rbx + HS_RE]
        call    cr_x25519
        mov     esi, eax
        test    eax, eax
        jnz     eex
        mov     rcx, rbx
        lea     rdx, [rsp+32]
        mov     r8d, 32
        call    mix_key
eex:    lea     rcx, [rsp+32]
        mov     edx, 32
        call    cr_wipe
        mov     eax, esi
        add     rsp, 72
        pop     rsi
        pop     rbx
        ret
ee ENDP

; cr_noise_init(rcx = hs, rdx = psk[32], r8 = prologue, r9 = prologuelen, [5] = epriv[32])
cr_noise_init PROC FRAME
        push    rbx
        .pushreg rbx
        push    rsi
        .pushreg rsi
        sub     rsp, 40
        .allocstack 40
        .endprolog
        mov     rbx, rcx
        mov     rsi, r8
        vmovdqu ymm0, YMMWORD PTR [rdx]
        vmovdqu YMMWORD PTR [rbx + HS_PSK], ymm0
        mov     rax, [rsp + 2*8 + 40 + 40]
        vmovdqu ymm0, YMMWORD PTR [rax]
        vmovdqu YMMWORD PTR [rbx + HS_EPRV], ymm0
        vmovdqu ymm0, YMMWORD PTR [protoname]
        vmovdqu YMMWORD PTR [rbx + HS_CK], ymm0
        vmovdqu YMMWORD PTR [rbx + HS_H], ymm0
        vpxor   xmm0, xmm0, xmm0
        vmovdqu YMMWORD PTR [rbx + HS_RE], ymm0
        vzeroupper
        mov     qword ptr [rbx + HS_N], 0
        mov     rcx, rbx
        mov     rdx, rsi
        mov     r8, r9
        call    mix_hash
        lea     rcx, [rbx + HS_EPUB]
        lea     rdx, [rbx + HS_EPRV]
        call    cr_x25519_base
        ; psk is the first token of message 1 on both sides, so it can be applied up front
        mov     rcx, rbx
        lea     rdx, [rbx + HS_PSK]
        mov     r8d, 32
        call    mix_key_and_hash
        add     rsp, 40
        pop     rsi
        pop     rbx
        ret
cr_noise_init ENDP

; write_msg: shared body of write_m1 / write_m2. rcx = hs, rdx = payload, r8 = plen, r9 = out,
; [5] = 1 to run the ee token after e. -> rax = 48 + plen, or -1.
write_msg PROC FRAME
        push    rbx
        .pushreg rbx
        push    rsi
        .pushreg rsi
        push    rdi
        .pushreg rdi
        push    r12
        .pushreg r12
        sub     rsp, 40
        .allocstack 40
        .endprolog
        mov     rbx, rcx
        mov     rsi, rdx
        mov     rdi, r8
        mov     r12, r9
        mov     rdx, r9
        call    write_e
        cmp     qword ptr [rsp + 4*8 + 40 + 40], 0
        je      @F
        mov     rcx, rbx
        call    ee
        test    eax, eax
        jnz     wfail
@@:     mov     rcx, rbx
        mov     rdx, rsi
        mov     r8, rdi
        lea     r9, [r12 + 32]
        call    encrypt_and_hash
        add     rax, 32
        jmp     wdone
wfail:  mov     rax, -1
wdone:  add     rsp, 40
        pop     r12
        pop     rdi
        pop     rsi
        pop     rbx
        ret
write_msg ENDP

; read_msg: shared body of read_m1 / read_m2. rcx = hs, rdx = msg, r8 = mlen, r9 = payload_out,
; [5] = 1 to run the ee token after e. -> rax = mlen - 48, or -1.
read_msg PROC FRAME
        push    rbx
        .pushreg rbx
        push    rsi
        .pushreg rsi
        push    rdi
        .pushreg rdi
        push    r12
        .pushreg r12
        sub     rsp, 40
        .allocstack 40
        .endprolog
        mov     rbx, rcx
        mov     rsi, rdx
        mov     rdi, r8
        mov     r12, r9
        cmp     rdi, 48
        jb      rfail
        cmp     rdi, CR_HS_MSG_MAX
        ja      rfail
        call    read_e
        cmp     qword ptr [rsp + 4*8 + 40 + 40], 0
        je      @F
        mov     rcx, rbx
        call    ee
        test    eax, eax
        jnz     rfail
@@:     mov     rcx, rbx
        lea     rdx, [rsi + 32]
        lea     r8, [rdi - 32]
        mov     r9, r12
        call    decrypt_and_hash
        jmp     rdone
rfail:  mov     rax, -1
rdone:  add     rsp, 40
        pop     r12
        pop     rdi
        pop     rsi
        pop     rbx
        ret
read_msg ENDP

; Public entry points: tail into the shared bodies with the ee flag as the 5th argument.
MSG_ENTRY MACRO body, flag
        sub     rsp, 56
        .allocstack 56
        .endprolog
        mov     qword ptr [rsp+32], flag
        call    body
        add     rsp, 56
        ret
ENDM

; cr_noise_write_m1(rcx = hs, rdx = payload, r8 = plen, r9 = out) -> rax = 48 + plen
cr_noise_write_m1 PROC FRAME
        MSG_ENTRY write_msg, 0
cr_noise_write_m1 ENDP

; cr_noise_read_m1(rcx = hs, rdx = msg, r8 = mlen, r9 = payload_out) -> rax = mlen - 48, or -1
cr_noise_read_m1 PROC FRAME
        MSG_ENTRY read_msg, 0
cr_noise_read_m1 ENDP

; cr_noise_write_m2(rcx = hs, rdx = payload, r8 = plen, r9 = out) -> rax = 48 + plen, or -1
cr_noise_write_m2 PROC FRAME
        MSG_ENTRY write_msg, 1
cr_noise_write_m2 ENDP

; cr_noise_read_m2(rcx = hs, rdx = msg, r8 = mlen, r9 = payload_out) -> rax = mlen - 48, or -1
cr_noise_read_m2 PROC FRAME
        MSG_ENTRY read_msg, 1
cr_noise_read_m2 ENDP

; cr_noise_split(rcx = hs, rdx = initiator, r8 = send_cs, r9 = recv_cs)
; (k1, k2) = HKDF(ck, empty, 2); the initiator sends with k1, the responder with k2.
cr_noise_split PROC FRAME
        push    rbx
        .pushreg rbx
        push    rsi
        .pushreg rsi
        push    rdi
        .pushreg rdi
        sub     rsp, 112
        .allocstack 112
        .endprolog
        ; k1 at rsp+48, k2 at rsp+80
        test    rdx, rdx
        jnz     @F
        xchg    r8, r9
@@:     mov     rsi, r8
        mov     rdi, r9
        mov     rbx, rcx
        mov     rcx, rbx
        mov     rdx, rbx
        xor     r8d, r8d
        lea     r9, [rsp+48]
        lea     rax, [rsp+80]
        mov     [rsp+32], rax
        mov     qword ptr [rsp+40], 0
        call    cr_hkdf
        mov     rcx, rsi
        lea     rdx, [rsp+48]
        call    cr_gcm_init
        mov     qword ptr [rsi + CS_N], 0
        mov     qword ptr [rsi + CS_N + 8], 0
        mov     rcx, rdi
        lea     rdx, [rsp+80]
        call    cr_gcm_init
        mov     qword ptr [rdi + CS_N], 0
        mov     qword ptr [rdi + CS_N + 8], 0
        lea     rcx, [rsp+48]
        mov     edx, 64
        call    cr_wipe
        add     rsp, 112
        pop     rdi
        pop     rsi
        pop     rbx
        ret
cr_noise_split ENDP

; cr_record_seal(rcx = cs, rdx = pt, r8 = ptlen, r9 = out) -> rax = ptlen + 18, or -1 if ptlen > 65519.
cr_record_seal PROC FRAME
        push    rbx
        .pushreg rbx
        sub     rsp, 64
        .allocstack 64
        .endprolog
        mov     rax, -1
        cmp     r8, CR_RECORD_MAX_PT
        ja      sdone
        mov     rbx, rcx
        lea     eax, [r8d + 16]
        xchg    al, ah
        mov     [r9], ax
        mov     [rsp+32], rdx
        mov     [rsp+40], r8
        lea     rax, [r9 + 2]
        mov     [rsp+48], rax
        mov     rdx, [rbx + CS_N]
        xor     r8d, r8d
        xor     r9d, r9d
        call    cr_gcm_seal
        inc     qword ptr [rbx + CS_N]
        add     rax, 2
sdone:  add     rsp, 64
        pop     rbx
        ret
cr_record_seal ENDP

; cr_record_open(rcx = cs, rdx = ct, r8 = ctlen, r9 = out) -> rax = ctlen - 16, or -1.
cr_record_open PROC FRAME
        push    rbx
        .pushreg rbx
        sub     rsp, 64
        .allocstack 64
        .endprolog
        mov     rax, -1
        cmp     r8, 65535
        ja      odone
        mov     rbx, rcx
        mov     [rsp+32], rdx
        mov     [rsp+40], r8
        mov     [rsp+48], r9
        mov     rdx, [rbx + CS_N]
        xor     r8d, r8d
        xor     r9d, r9d
        call    cr_gcm_open
        cmp     rax, -1
        je      odone
        inc     qword ptr [rbx + CS_N]
odone:  add     rsp, 64
        pop     rbx
        ret
cr_record_open ENDP

END
