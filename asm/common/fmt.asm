; Number formatting/parsing and console output
include common.inc

.data
s_nl        db 13, 10
s_hexdig    db "0123456789abcdef"

.code

; fmt_u64(rcx dst, rdx value) -> rax length. Writes decimal digits, no terminator.
; Leaf; clobbers rcx, rdx, r8-r11. (Win64 has no red zone, so digits are counted first
; and written straight into dst from the end.)
fmt_u64 proc
    mov r8, rcx
    mov r9, rdx
    mov rax, rdx
    mov r10d, 10
    xor r11d, r11d
@@: xor edx, edx
    div r10
    inc r11
    test rax, rax
    jnz @B
    mov rax, r9
    lea rcx, [r8+r11]
@@: xor edx, edx
    div r10
    add dl, '0'
    dec rcx
    mov [rcx], dl
    test rax, rax
    jnz @B
    mov rax, r11
    ret
fmt_u64 endp

; fmt_hex(rcx dst, rdx value, r8 digits) - writes `digits` lowercase hex digits.
; Leaf; clobbers rax, rdx, r8, r9.
fmt_hex proc
    lea r9, s_hexdig
@@: dec r8
    js done
    mov eax, edx
    and eax, 15
    mov al, [r9+rax]
    mov [rcx+r8], al
    shr rdx, 4
    jmp @B
done:
    ret
fmt_hex endp

; parse_u32(rcx str, rdx len) -> rax value, or -1 if empty, non-digit or > 0FFFFFFFFh.
; Leaf; clobbers rcx, rdx, r8, r9.
parse_u32 proc
    mov rax, -1
    test rdx, rdx
    jz done
    xor eax, eax
    xor r9d, r9d
@@: movzx r8d, byte ptr [rcx+r9]
    sub r8d, '0'
    cmp r8d, 9
    ja bad
    imul rax, rax, 10
    add rax, r8
    mov r8d, 0FFFFFFFFh
    cmp rax, r8
    ja bad
    inc r9
    cmp r9, rdx
    jb @B
done:
    ret
bad:
    mov rax, -1
    ret
parse_u32 endp

; parse_hex(rcx src, rdx len, r8 dst) -> eax 0, or -1 if len is odd or a char isn't hex.
; Writes len/2 bytes. Leaf; clobbers rax, rcx, rdx, r8-r11.
parse_hex proc
    test edx, 1
    jnz bad
    add rdx, rcx
next:
    cmp rcx, rdx
    jae ok
    xor r11d, r11d
    mov r10d, 2
digit:
    movzx eax, byte ptr [rcx]
    inc rcx
    lea r9d, [rax-'0']
    cmp r9d, 9
    jbe @F
    or eax, 20h                 ; folds A-F to a-f
    lea r9d, [rax-'a']
    cmp r9d, 5
    ja bad
    add r9d, 10
@@: shl r11d, 4
    or r11d, r9d
    dec r10d
    jnz digit
    mov [r8], r11b
    inc r8
    jmp next
ok:
    xor eax, eax
    ret
bad:
    mov eax, -1
    ret
parse_hex endp

; str_len(rcx zstr) -> rax. Leaf; clobbers rax.
str_len proc
    xor eax, eax
@@: cmp byte ptr [rcx+rax], 0
    je done
    inc rax
    jmp @B
done:
    ret
str_len endp

; con_write(ecx STD_*_HANDLE, rdx ptr, r8 len). Clobbers volatiles.
con_write proc frame
    ENTRY 16, rbx, rsi
    mov rbx, rdx
    mov rsi, r8
    xcall GetStdHandle
    mov rcx, rax
    mov rdx, rbx
    mov r8, rsi
    lea r9, [rsp+LOC]
    mov qword ptr [rsp+ARG5], 0
    xcall WriteFile
    EXIT
con_write endp

; con_print(ecx STD_*_HANDLE, rdx zstr) - writes the string and CRLF. Clobbers volatiles.
con_print proc frame
    ENTRY 0, rbx, rsi
    mov ebx, ecx
    mov rsi, rdx
    mov rcx, rdx
    xcall str_len
    mov r8, rax
    mov rdx, rsi
    mov ecx, ebx
    xcall con_write
    mov ecx, ebx
    lea rdx, s_nl
    mov r8d, 2
    xcall con_write
    EXIT
con_print endp

; fatal(rcx zstr) - prints to stderr and exits with code 1. Does not return.
fatal proc frame
    ENTRY 0
    mov rdx, rcx
    mov ecx, STD_ERROR_HANDLE
    xcall con_print
    mov ecx, 1
    xcall ExitProcess
    EXIT
fatal endp

end
