; cryptotest.exe entry point: runs every known-answer test, exit code 0 only if all pass.
; Pass --long to also run the 1,000,000-iteration X25519 test.
OPTION PROC:PRIVATE

PUBLIC start
PUBLIC t_long

EXTERN ExitProcess:PROC
EXTERN GetCommandLineA:PROC
EXTERN t_print:PROC
EXTERN t_udec:PROC
EXTERN t_fails:DWORD
EXTERN test_hash:PROC
EXTERN test_gcm:PROC
EXTERN test_x25519:PROC
EXTERN test_noise:PROC
EXTERN test_speed:PROC

.data
t_long  dd 0
s_head  db "cryptotest: EventsManager asm crypto module (M2)", 13, 10, 0
s_pass  db "ALL PASSED", 13, 10, 0
s_fail  db "FAILED: ", 0
s_nl    db 13, 10, 0
s_flag  db "--long", 0

.code

start PROC FRAME
        sub     rsp, 40
        .allocstack 40
        .endprolog
        call    GetCommandLineA
        ; substring search for --long
        lea     r9, s_flag
sl:     cmp     byte ptr [rax], 0
        je      run
        xor     ecx, ecx
sc:     mov     dl, [r9+rcx]
        test    dl, dl
        jz      found
        cmp     dl, [rax+rcx]
        jne     snext
        inc     ecx
        jmp     sc
found:  mov     t_long, 1
        jmp     run
snext:  inc     rax
        jmp     sl
run:    lea     rcx, s_head
        call    t_print
        call    test_hash
        call    test_gcm
        call    test_x25519
        call    test_noise
        mov     eax, t_fails
        test    eax, eax
        jnz     bad
        call    test_speed
        lea     rcx, s_pass
        call    t_print
        xor     ecx, ecx
        call    ExitProcess
bad:    lea     rcx, s_fail
        call    t_print
        mov     ecx, t_fails
        call    t_udec
        lea     rcx, s_nl
        call    t_print
        mov     ecx, 1
        call    ExitProcess
start ENDP

END
