; Growable byte buffers (BUF: data, len, cap)
include common.inc

BUF_MIN equ 4096

.code

; buf_reserve(rcx buf, rdx extra) -> rax data. Ensures cap >= len + extra, growing
; geometrically so repeated appends stay amortised O(1). Clobbers volatiles.
buf_reserve proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    mov rax, [rbx].BUF.len
    add rdx, rax
    mov rax, [rbx].BUF.data
    cmp rdx, [rbx].BUF.cap
    jbe done
    mov rax, [rbx].BUF.cap
    add rax, rax
    cmp rax, rdx
    cmovb rax, rdx
    mov ecx, BUF_MIN
    cmp rax, rcx
    cmovb rax, rcx
    mov [rbx].BUF.cap, rax
    mov rdx, rax
    mov rcx, [rbx].BUF.data
    xcall mem_realloc
    mov [rbx].BUF.data, rax
done:
    EXIT
buf_reserve endp

; buf_append(rcx buf, rdx src, r8 n). Clobbers volatiles.
buf_append proc frame
    ENTRY 0, rbx, rsi, rdi
    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8
    mov rdx, r8
    xcall buf_reserve
    mov rcx, rax
    add rcx, [rbx].BUF.len
    mov rdx, rsi
    mov r8, rdi
    xcall mem_copy
    add [rbx].BUF.len, rdi
    EXIT
buf_append endp

; buf_consume(rcx buf, rdx n) - drops the first n bytes, keeping the rest at the front.
; Clobbers volatiles.
buf_consume proc frame
    ENTRY 0
    mov r8, [rcx].BUF.len
    sub r8, rdx
    mov [rcx].BUF.len, r8
    jz done
    test rdx, rdx
    jz done
    mov rax, [rcx].BUF.data
    add rdx, rax
    mov rcx, rax
    xcall mem_copy
done:
    EXIT
buf_consume endp

; buf_free(rcx buf) - releases storage and zeroes the descriptor. Clobbers volatiles.
buf_free proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    mov rcx, [rbx].BUF.data
    xcall mem_free
    xor eax, eax
    mov [rbx].BUF.data, rax
    mov [rbx].BUF.len, rax
    mov [rbx].BUF.cap, rax
    EXIT
buf_free endp

end
