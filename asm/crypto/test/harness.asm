; Test harness: console output, hex decoding, pass/fail bookkeeping. No CRT.
OPTION PROC:PRIVATE

PUBLIC t_print
PUBLIC t_write
PUBLIC t_hex
PUBLIC t_unhex
PUBLIC t_expect
PUBLIC t_check
PUBLIC t_udec
PUBLIC t_fails
PUBLIC t_scratch

EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC

.data
t_fails dd 0
hout    dq 0
written dd 0
s_ok    db "  ok    ", 0
s_fail  db "  FAIL  ", 0
s_nl    db 13, 10, 0
s_got   db "          got  ", 0
s_want  db "          want ", 0
hexd    db "0123456789abcdef"

.data?
ALIGN 16
t_scratch db 70000 dup(?)
want    db 70000 dup(?)
hexbuf  db 140 dup(?)
decbuf  db 32 dup(?)

.code

; t_write(rcx = buf, rdx = len). Writes raw bytes to stdout.
t_write PROC FRAME
        push    rbx
        .pushreg rbx
        push    rsi
        .pushreg rsi
        sub     rsp, 56
        .allocstack 56
        .endprolog
        mov     rbx, rcx
        mov     rsi, rdx
        mov     rcx, hout
        test    rcx, rcx
        jnz     have
        mov     ecx, -11
        call    GetStdHandle
        mov     hout, rax
        mov     rcx, rax
have:   mov     rdx, rbx
        mov     r8, rsi
        lea     r9, written
        mov     qword ptr [rsp+32], 0
        call    WriteFile
        add     rsp, 56
        pop     rsi
        pop     rbx
        ret
t_write ENDP

; t_print(rcx = zero-terminated string).
t_print PROC
        mov     rdx, rcx
        xor     eax, eax
@@:     cmp     byte ptr [rdx], 0
        je      @F
        inc     rdx
        jmp     @B
@@:     sub     rdx, rcx
        jmp     t_write
t_print ENDP

; t_udec(rcx = unsigned value). Prints it in decimal.
t_udec PROC FRAME
        sub     rsp, 40
        .allocstack 40
        .endprolog
        mov     rax, rcx
        lea     r8, decbuf+32
        mov     r9, r8
        mov     ecx, 10
@@:     xor     edx, edx
        div     rcx
        add     dl, '0'
        dec     r8
        mov     [r8], dl
        test    rax, rax
        jnz     @B
        mov     rcx, r8
        mov     rdx, r9
        sub     rdx, r8
        call    t_write
        add     rsp, 40
        ret
t_udec ENDP

; t_hex(rcx = buf, rdx = len). Prints up to 64 bytes as hex, then a newline.
t_hex PROC FRAME
        sub     rsp, 40
        .allocstack 40
        .endprolog
        cmp     rdx, 64
        jbe     @F
        mov     edx, 64
@@:     lea     r8, hexbuf
        lea     r10, hexd
        xor     r9d, r9d
hl:     cmp     r9, rdx
        jae     hd
        movzx   eax, byte ptr [rcx+r9]
        mov     r11d, eax
        shr     eax, 4
        and     r11d, 15
        mov     al, [r10+rax]
        mov     [r8+r9*2], al
        mov     al, [r10+r11]
        mov     [r8+r9*2+1], al
        inc     r9
        jmp     hl
hd:     lea     rdx, [rdx*2]
        mov     word ptr [r8+rdx], 0a0dh
        add     rdx, 2
        mov     rcx, r8
        call    t_write
        add     rsp, 40
        ret
t_hex ENDP

; t_unhex(rcx = dst, rdx = zero-terminated hex) -> rax = bytes written.
t_unhex PROC
        mov     r8, rcx
unl:    movzx   eax, byte ptr [rdx]
        test    eax, eax
        jz      und
        call    nib
        mov     r9d, eax
        shl     r9d, 4
        movzx   eax, byte ptr [rdx+1]
        call    nib
        or      eax, r9d
        mov     [r8], al
        inc     r8
        add     rdx, 2
        jmp     unl
und:    mov     rax, r8
        sub     rax, rcx
        ret
nib:    cmp     eax, '9'
        jbe     dig
        or      eax, 20h
        sub     eax, 'a' - 10
        ret
dig:    sub     eax, '0'
        ret
t_unhex ENDP

; t_check(rcx = name, edx = nonzero if passed) -> eax = edx != 0.
t_check PROC FRAME
        push    rbx
        .pushreg rbx
        push    rsi
        .pushreg rsi
        sub     rsp, 40
        .allocstack 40
        .endprolog
        mov     rsi, rcx
        xor     ebx, ebx
        test    edx, edx
        setnz   bl
        lea     rcx, s_ok
        test    ebx, ebx
        jnz     @F
        inc     t_fails
        lea     rcx, s_fail
@@:     call    t_print
        mov     rcx, rsi
        call    t_print
        lea     rcx, s_nl
        call    t_print
        mov     eax, ebx
        add     rsp, 40
        pop     rsi
        pop     rbx
        ret
t_check ENDP

; t_expect(rcx = name, rdx = got, r8 = expected hex). Compares hexlen/2 bytes -> eax = 1 if equal.
t_expect PROC FRAME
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
        mov     r12, rcx
        mov     rbx, rdx
        lea     rcx, want
        mov     rdx, r8
        call    t_unhex
        mov     rdi, rax
        mov     rsi, rbx
        lea     r8, want
        xor     ecx, ecx
        xor     edx, edx
cmpl:   cmp     rcx, rdi
        jae     cmpd
        mov     al, [rsi+rcx]
        xor     al, [r8+rcx]
        or      dl, al
        inc     rcx
        jmp     cmpl
cmpd:   xor     eax, eax
        test    dl, dl
        sete    al
        mov     rcx, r12
        mov     edx, eax
        call    t_check
        test    eax, eax
        jnz     done
        lea     rcx, s_got
        call    t_print
        mov     rcx, rbx
        mov     rdx, rdi
        call    t_hex
        lea     rcx, s_want
        call    t_print
        lea     rcx, want
        mov     rdx, rdi
        call    t_hex
        xor     eax, eax
done:   add     rsp, 40
        pop     r12
        pop     rdi
        pop     rsi
        pop     rbx
        ret
t_expect ENDP

END
