; Frame parsing (SPEC 2) and the ERR frames the broker originates
include server.inc

.data?
g_errbuf    db HEAD + 512 dup(?)

.code

; frames_parse(rcx conn) - routes every complete frame at the front of ibuf, then keeps
; the partial remainder. Closes the conn on a length or topicLen violation.
; Clobbers volatiles.
; rbx = conn, r12 = ibuf data, r13 = ibuf len, r14 = parse offset, r15 = frame length
frames_parse proc frame
    ENTRY 0, rbx, r12, r13, r14, r15
    mov rbx, rcx
    mov r12, [rbx].CONN.ibuf.data
    mov r13, [rbx].CONN.ibuf.len
    xor r14d, r14d
next:
    mov rax, r13
    sub rax, r14
    cmp rax, 4
    jb partial_unknown
    mov r15d, [r12+r14]
    bswap r15d
    add r15, 4
    cmp r15, HEAD
    jb bad
    cmp r15, MAX_FRAME
    ja bad
    cmp rax, r15
    jb partial
    movzx eax, byte ptr [r12+r14+9]
    lea rcx, [r15-HEAD]
    cmp rax, rcx
    ja bad
    lea rdx, [r12+r14]
    add r14, r15
    mov rcx, rbx
    mov r8, r15
    xcall route
    test [rbx].CONN.flags, F_CLOSED
    jnz done
    jmp next
partial_unknown:
    xor r15d, r15d
partial:
    mov [rbx].CONN.need, r15
    lea rcx, [rbx].CONN.ibuf
    mov rdx, r14
    xcall buf_consume
    ; a large frame grew the buffer; give it back once it is empty
    cmp [rbx].CONN.ibuf.len, 0
    jne done
    cmp [rbx].CONN.ibuf.cap, IBUF_KEEP
    jbe done
    mov rcx, [rbx].CONN.ibuf.data
    mov edx, IBUF_INIT
    xcall mem_realloc
    mov [rbx].CONN.ibuf.data, rax
    mov [rbx].CONN.ibuf.cap, IBUF_INIT
    jmp done
bad:
    mov rcx, rbx
    xcall conn_close
done:
    EXIT
frames_parse endp

; frame_err(rcx conn, edx rid, r8 msg, r9 len<=512) - queues ERR(rid, msg). Clobbers volatiles.
frame_err proc frame
    ENTRY 0, rbx, rsi
    mov rbx, rcx
    mov rsi, r9
    lea rcx, g_errbuf
    lea eax, [r9+HEAD-4]
    bswap eax
    mov [rcx], eax
    mov byte ptr [rcx+4], T_ERR
    bswap edx
    mov [rcx+5], edx
    mov byte ptr [rcx+9], 0
    add rcx, HEAD
    mov rdx, r8
    mov r8, r9
    xcall mem_copy
    mov rcx, rbx
    lea rdx, g_errbuf
    lea r8, [rsi+HEAD]
    xcall conn_out
    EXIT
frame_err endp


end
