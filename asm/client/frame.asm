; Frame encoding into a connection's write queue, and inbound frame splitting (SPEC 2)
include internal.inc

.code

; frame_begin(rcx cc, edx type, r8d rid, r9 topic, [ARG5] tlen, [ARG6] blen) -> rax body
; pointer: appends the header and topic to cc.wq and reserves blen body bytes that the caller
; fills. Marks the connection dirty. Clobbers volatiles.
; rbx = cc, rsi = topic, rdi = frame start
frame_begin proc frame
    ENTRY 16, rbx, rsi, rdi, r12, r13
    mov rbx, rcx
    mov rsi, r9
    mov r12d, edx
    mov r13d, r8d
    mov rdx, ARGIN(5)
    mov rax, ARGIN(6)
    mov [rsp+LOC], rdx
    lea rdx, [rdx+rax+HEAD]
    mov [rsp+LOC+8], rdx
    lea rcx, [rbx].CC.wq
    xcall buf_reserve
    mov rdi, rax
    add rdi, [rbx].CC.wq.len
    mov rax, [rsp+LOC+8]
    add [rbx].CC.wq.len, rax
    sub eax, 4
    bswap eax
    mov [rdi], eax
    mov [rdi+4], r12b
    bswap r13d
    mov [rdi+5], r13d
    mov r8, [rsp+LOC]
    mov [rdi+9], r8b
    lea rcx, [rdi+HEAD]
    mov rdx, rsi
    xcall mem_copy
    mov rcx, rbx
    call mark_dirty
    mov rax, [rsp+LOC]
    lea rax, [rdi+rax+HEAD]
    EXIT
frame_begin endp

; frame_out(rcx cc, edx type, r8d rid, r9 topic, [ARG5] tlen, [ARG6] body, [ARG7] blen) -
; queues a complete frame. Clobbers volatiles.
frame_out proc frame
    ENTRY 0, rbx, rsi
    mov rax, ARGIN(5)
    mov rbx, ARGIN(6)
    mov rsi, ARGIN(7)
    mov [rsp+ARG5], rax
    mov [rsp+ARG6], rsi
    xcall frame_begin
    mov rcx, rax
    mov rdx, rbx
    mov r8, rsi
    xcall mem_copy
    EXIT
frame_out endp

; frames_parse(rcx cc) - dispatches every complete frame in ibuf to client_frame, keeps a
; trailing partial frame. A malformed length closes the connection. Clobbers volatiles.
; rbx = cc, rsi = offset, rdi = frame size, r12 = max frame
frames_parse proc frame
    ENTRY 0, rbx, rsi, rdi, r12
    mov rbx, rcx
    mov rax, [rbx].CC.owner
    mov r12d, [rax].CLIENT.maxframe
    xor esi, esi
    mov [rbx].CC.need, 0
next:
    mov rax, [rbx].CC.ibuf.len
    sub rax, rsi
    cmp rax, 4
    jb consumed
    mov rcx, [rbx].CC.ibuf.data
    add rcx, rsi
    mov edi, [rcx]
    bswap edi
    add rdi, 4
    cmp rdi, HEAD
    jb bad
    cmp rdi, r12
    ja bad
    cmp rax, rdi
    jb partial
    movzx edx, byte ptr [rcx+9]
    lea rdx, [rdx+HEAD]
    cmp rdx, rdi
    ja bad
    mov rdx, rcx
    mov rcx, rbx
    mov r8, rdi
    xcall client_frame
    add rsi, rdi
    test [rbx].CC.flags, F_CLOSED
    jnz done
    jmp next
partial:
    mov [rbx].CC.need, rdi
consumed:
    lea rcx, [rbx].CC.ibuf
    mov rdx, rsi
    xcall buf_consume
    cmp [rbx].CC.ibuf.len, 0
    jne done
    ; a burst must not pin its peak receive buffer
    cmp [rbx].CC.ibuf.cap, BUF_KEEP * 4
    jbe done
    lea rcx, [rbx].CC.ibuf
    xcall buf_free
    jmp done
bad:
    mov rcx, rbx
    xcall cc_close
done:
    EXIT
frames_parse endp

end
