; Inbound frames on a ready connection: RES/ERR settle calls, PUB (deduplicated) and REQ go to
; handlers, CLUSTER updates the broker list, REDIRECT starts a move (SPEC 5)
include internal.inc

.data
s_noh       db "no handler"

.code

; on_request(rcx cc, edx rid, r8 topic, r9 tlen, [5] body, [6] blen) - serves a REQ and
; queues RES/ERR on the connection it arrived on. Clobbers volatiles.
; rbx = cc, rsi = client, edi = rid
on_request proc private frame
    ENTRY 0, rbx, rsi, rdi, r12, r13
    mov rbx, rcx
    mov rsi, [rcx].CC.owner
    mov edi, edx
    mov r12, r8
    mov r13, r9
    mov rcx, rsi
    mov rdx, r12
    mov r8, r13
    xcall handler_find
    test rax, rax
    jz nohandler
    mov [rsi].CLIENT.scratch.len, 0
    mov rcx, rax
    mov rdx, rsi
    mov r8d, BUS_REQ
    mov r9, r12
    mov [rsp+ARG5], r13
    mov rax, ARGIN(5)
    mov [rsp+ARG6], rax
    mov rax, ARGIN(6)
    mov [rsp+ARG7], rax
    lea rax, [rsi].CLIENT.scratch
    mov [rsp+ARG8], rax
    xcall invoke_handler
    mov edx, T_RES
    test eax, eax
    jz @F
    mov edx, T_ERR
@@: mov rax, [rsi].CLIENT.scratch.data
    mov [rsp+ARG6], rax
    mov rax, [rsi].CLIENT.scratch.len
    mov [rsp+ARG7], rax
    jmp reply
nohandler:
    mov edx, T_ERR
    lea rax, s_noh
    mov [rsp+ARG6], rax
    mov qword ptr [rsp+ARG7], sizeof s_noh
reply:
    mov rcx, rbx
    mov r8d, edi
    xor r9d, r9d
    mov qword ptr [rsp+ARG5], 0
    xcall frame_out
    EXIT
on_request endp

; client_frame(rcx cc, rdx frame, r8 size) - one inbound frame (already validated).
; Clobbers volatiles.
; rbx = cc, rsi = client, rdi = frame, r12 = body, r13 = body length, r14 = topic length
client_frame proc frame
    ENTRY 0, rbx, rsi, rdi, r12, r13, r14
    mov rbx, rcx
    mov rsi, [rcx].CC.owner
    mov rdi, rdx
    movzx r14d, byte ptr [rdx+9]
    lea r12, [rdx+r14+HEAD]
    lea r13, [r8-HEAD]
    sub r13, r14
    movzx eax, byte ptr [rdi+4]
    and eax, 7Fh
    mov edx, [rdi+5]
    bswap edx
    cmp eax, T_PUB
    je pub
    cmp eax, T_RES
    je settle
    cmp eax, T_ERR
    je settle
    cmp eax, T_REQ
    je req
    cmp eax, T_CLUSTER
    je cluster
    cmp eax, T_REDIRECT
    je redirect
    jmp done
settle:
    mov rcx, rsi
    mov r8d, eax
    mov r9, r12
    mov [rsp+ARG5], r13
    xcall calls_settle
    jmp done
pub:
    cmp r13, PUB_ID
    jb done
    mov rcx, rsi
    mov r8d, edx
    mov rdx, r12
    xcall dedup_seen
    test eax, eax
    jnz done
    mov rcx, rsi
    lea rdx, [rdi+HEAD]
    mov r8, r14
    xcall handler_find
    test rax, rax
    jz done
    mov rcx, rax
    mov rdx, rsi
    mov r8d, BUS_PUB
    lea r9, [rdi+HEAD]
    mov [rsp+ARG5], r14
    lea rax, [r12+PUB_ID]
    mov [rsp+ARG6], rax
    lea rax, [r13-PUB_ID]
    mov [rsp+ARG7], rax
    mov qword ptr [rsp+ARG8], 0
    xcall invoke_handler
    jmp done
req:
    mov rcx, rbx
    lea r8, [rdi+HEAD]
    mov r9, r14
    mov [rsp+ARG5], r12
    mov [rsp+ARG6], r13
    xcall on_request
    jmp done
cluster:
    mov rcx, rsi
    mov rdx, r12
    mov r8, r13
    xcall links_cluster
    jmp done
redirect:
    ; only follow redirects on the current connection, to brokers our broker vouched for
    cmp rbx, [rsi].CLIENT.cur
    jne done
    cmp [rsi].CLIENT.moving, 0
    jne done
    mov rcx, rsi
    lea rdx, [rdi+HEAD]
    mov r8, r14
    xcall links_listed
    test eax, eax
    jz done
    inc [rsi].CLIENT.nredir
    mov rcx, rsi
    lea rdx, [rdi+HEAD]
    mov r8, r14
    xcall links_move
done:
    EXIT
client_frame endp

end
