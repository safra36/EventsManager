; OS randomness (BCryptGenRandom) and memory wiping.
OPTION PROC:PRIVATE

PUBLIC cr_random
PUBLIC cr_wipe

EXTERN BCryptGenRandom:PROC

BCRYPT_USE_SYSTEM_PREFERRED_RNG EQU 2

.code

; cr_random(rcx = buf, rdx = len < 2^32) -> eax = 0 ok, -1 on failure.
cr_random PROC FRAME
        sub     rsp, 40
        .allocstack 40
        .endprolog
        mov     r8d, edx
        mov     rdx, rcx
        xor     ecx, ecx
        mov     r9d, BCRYPT_USE_SYSTEM_PREFERRED_RNG
        call    BCryptGenRandom
        ; NTSTATUS: 0 = success, anything else (negative) = failure
        neg     eax
        sbb     eax, eax
        add     rsp, 40
        ret
cr_random ENDP

; cr_wipe(rcx = buf, rdx = len). Zeroes len bytes.
cr_wipe PROC FRAME
        push    rdi
        .pushreg rdi
        .endprolog
        mov     rdi, rcx
        mov     rcx, rdx
        xor     eax, eax
        rep stosb
        pop     rdi
        ret
cr_wipe ENDP

END
