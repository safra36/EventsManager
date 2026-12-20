; HMAC-SHA256 (RFC 2104) and the Noise HKDF (Noise rev 34 section 4.3, SPEC 3.2).
; Context layout (CR_HMAC_CTX, 224 bytes, no alignment requirement):
;   +0   inner SHA-256 ctx (key ^ ipad already absorbed)
;   +112 outer SHA-256 ctx (key ^ opad already absorbed)
OPTION PROC:PRIVATE

PUBLIC cr_hmac_init
PUBLIC cr_hmac_update
PUBLIC cr_hmac_final
PUBLIC cr_hmac
PUBLIC cr_hkdf

EXTERN cr_sha256_init:PROC
EXTERN cr_sha256_update:PROC
EXTERN cr_sha256_final:PROC
EXTERN cr_sha256:PROC

.code

; cr_hmac_init(rcx = ctx, rdx = key, r8 = keylen). Keys over 64 bytes are hashed first.
cr_hmac_init PROC FRAME
        push    rbx
        .pushreg rbx
        push    rsi
        .pushreg rsi
        push    rdi
        .pushreg rdi
        sub     rsp, 96
        .allocstack 96
        .endprolog
        ; key block at rsp+32 (64 bytes)
        mov     rbx, rcx
        lea     rdi, [rsp+32]
        xor     eax, eax
        mov     ecx, 64
        rep stosb
        cmp     r8, 64
        ja      longk
        lea     rdi, [rsp+32]
        mov     rsi, rdx
        mov     rcx, r8
        rep movsb
        jmp     pads
longk:  mov     rcx, rdx
        mov     rdx, r8
        lea     r8, [rsp+32]
        call    cr_sha256
pads:   mov     rax, 3636363636363636h
        xor     ecx, ecx
ipad:   xor     [rsp+32+rcx*8], rax
        inc     ecx
        cmp     ecx, 8
        jb      ipad
        mov     rcx, rbx
        call    cr_sha256_init
        mov     rcx, rbx
        lea     rdx, [rsp+32]
        mov     r8d, 64
        call    cr_sha256_update
        ; ipad ^ opad turns the ipad block into the opad block in place
        mov     rax, 6a6a6a6a6a6a6a6ah
        xor     ecx, ecx
opad:   xor     [rsp+32+rcx*8], rax
        inc     ecx
        cmp     ecx, 8
        jb      opad
        lea     rcx, [rbx+112]
        call    cr_sha256_init
        lea     rcx, [rbx+112]
        lea     rdx, [rsp+32]
        mov     r8d, 64
        call    cr_sha256_update
        lea     rdi, [rsp+32]
        xor     eax, eax
        mov     ecx, 64
        rep stosb
        add     rsp, 96
        pop     rdi
        pop     rsi
        pop     rbx
        ret
cr_hmac_init ENDP

; cr_hmac_update(rcx = ctx, rdx = data, r8 = len).
cr_hmac_update PROC
        jmp     cr_sha256_update
cr_hmac_update ENDP

; cr_hmac_final(rcx = ctx, rdx = out[32]). ctx must be re-initialised before reuse.
cr_hmac_final PROC FRAME
        push    rbx
        .pushreg rbx
        push    rsi
        .pushreg rsi
        sub     rsp, 72
        .allocstack 72
        .endprolog
        ; inner digest at rsp+32
        mov     rbx, rcx
        mov     rsi, rdx
        lea     rdx, [rsp+32]
        call    cr_sha256_final
        lea     rcx, [rbx+112]
        lea     rdx, [rsp+32]
        mov     r8d, 32
        call    cr_sha256_update
        lea     rcx, [rbx+112]
        mov     rdx, rsi
        call    cr_sha256_final
        add     rsp, 72
        pop     rsi
        pop     rbx
        ret
cr_hmac_final ENDP

; cr_hmac(rcx = key, rdx = keylen, r8 = data, r9 = len, [stack5] = out[32]). One-shot.
cr_hmac PROC FRAME
        push    rbx
        .pushreg rbx
        push    rsi
        .pushreg rsi
        push    rdi
        .pushreg rdi
        sub     rsp, 256
        .allocstack 256
        .endprolog
        ; ctx at rsp+32 (224 bytes)
        mov     rsi, r8
        mov     rdi, r9
        mov     rbx, [rsp + 3*8 + 256 + 40]
        mov     r8, rdx
        mov     rdx, rcx
        lea     rcx, [rsp+32]
        call    cr_hmac_init
        lea     rcx, [rsp+32]
        mov     rdx, rsi
        mov     r8, rdi
        call    cr_sha256_update
        lea     rcx, [rsp+32]
        mov     rdx, rbx
        call    cr_hmac_final
        add     rsp, 256
        pop     rdi
        pop     rsi
        pop     rbx
        ret
cr_hmac ENDP

; cr_hkdf(rcx = ck[32], rdx = ikm, r8 = ikmlen, r9 = out1[32], [stack5] = out2[32], [stack6] = out3[32] or 0)
; Noise HKDF: t = HMAC(ck, ikm); o1 = HMAC(t, 01); o2 = HMAC(t, o1||02); o3 = HMAC(t, o2||03).
; Outputs may alias ck or ikm (all reads finish before any output is written).
cr_hkdf PROC FRAME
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
        sub     rsp, 640
        .allocstack 640
        .endprolog
        ; rsp+32  keyed ctx for t (224)   rsp+256 work ctx (224)
        ; rsp+480 t (32)  rsp+512 o1 o2 o3 (96)  rsp+608 counter byte
        mov     r12, r9
        mov     rsi, rdx
        mov     rdi, r8
        mov     rdx, rcx
        mov     r8d, 32
        lea     rcx, [rsp+256]
        call    cr_hmac_init
        lea     rcx, [rsp+256]
        mov     rdx, rsi
        mov     r8, rdi
        call    cr_sha256_update
        lea     rcx, [rsp+256]
        lea     rdx, [rsp+480]
        call    cr_hmac_final
        ; key t once, then clone the keyed state for every output
        lea     rcx, [rsp+32]
        lea     rdx, [rsp+480]
        mov     r8d, 32
        call    cr_hmac_init

        xor     ebx, ebx
outer:  lea     rsi, [rsp+32]
        lea     rdi, [rsp+256]
        mov     ecx, 224
        rep movsb
        test    ebx, ebx
        jz      first
        lea     rcx, [rsp+256]
        lea     rdx, [rsp+512+rbx*8-32]
        mov     r8d, 32
        call    cr_sha256_update
first:  mov     eax, ebx
        shr     eax, 2
        inc     eax
        mov     [rsp+608], al
        lea     rcx, [rsp+256]
        lea     rdx, [rsp+608]
        mov     r8d, 1
        call    cr_sha256_update
        lea     rcx, [rsp+256]
        lea     rdx, [rsp+512+rbx*8]
        call    cr_hmac_final
        add     ebx, 4
        cmp     ebx, 8
        jb      outer
        mov     r13, [rsp + 5*8 + 640 + 48]
        test    r13, r13
        jz      copy
        cmp     ebx, 12
        jb      outer

copy:   lea     rsi, [rsp+512]
        mov     rdi, r12
        mov     ecx, 32
        rep movsb
        mov     rdi, [rsp + 5*8 + 640 + 40]
        mov     ecx, 32
        rep movsb
        test    r13, r13
        jz      wipe
        mov     rdi, r13
        mov     ecx, 32
        rep movsb
wipe:   lea     rdi, [rsp+32]
        mov     ecx, 608
        xor     eax, eax
        rep stosb
        add     rsp, 640
        pop     r13
        pop     r12
        pop     rdi
        pop     rsi
        pop     rbx
        ret
cr_hkdf ENDP

END
