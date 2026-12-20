; Frame routing (SPEC 4.3). Frames are forwarded as the original bytes; only the rid
; (and the REROUTED bit) is rewritten in place inside the sender's receive buffer.
include server.inc

.data
s_nohandler db "no handler for "
NOHANDLER_LEN equ $ - s_nohandler

.data?
g_msgbuf    db 512 dup(?)

.code

; route(rcx conn, rdx frame, r8 len) - dispatches one validated frame. Clobbers volatiles.
; rbx = sender, rsi = frame, rdi = frame length
route proc frame
    ENTRY 0, rbx, rsi, rdi, r12, r13
    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8
    inc g_frames
    add g_bytes, rdi
    inc [rbx].CONN.frames_in
    add [rbx].CONN.bytes_in, rdi
    movzx eax, byte ptr [rsi+4]
    and eax, not REROUTED
    cmp eax, T_PUB
    je pub
    cmp eax, T_REQ
    je req
    cmp eax, T_RES
    je reply
    cmp eax, T_ERR
    je reply
    cmp eax, T_SUB
    je sub_
    cmp eax, T_UNSUB
    je unsub
    cmp eax, T_DRAIN
    je drain
    cmp eax, T_CLUSTER
    je done
    cmp eax, T_REDIRECT
    je done
    cmp eax, T_PEER
    je cluster
    cmp eax, T_LOAD
    je cluster
    jmp close

cluster:
    ; PEER/LOAD without cluster mode close the sender, like any unknown type
    cmp g_cluster, 0
    je close
    mov rcx, rbx
    mov rdx, rsi
    mov r8, rdi
    xcall cluster_frame
    jmp done

reply:
    ; only the peer the request was sent to may answer it
    mov ecx, [rsi+5]
    bswap ecx
    xcall pending_find
    test rax, rax
    jz done
    cmp [rax].PEND.to, rbx
    jne done
    mov r12, [rax].PEND.from
    mov edx, [rax].PEND.orig
    bswap edx
    mov [rsi+5], edx
    mov rcx, rax
    xcall pending_del
    mov rcx, r12
    mov rdx, rsi
    mov r8, rdi
    xcall conn_out
    jmp done

drain:
    test [rbx].CONN.flags, F_LINK
    jnz close
    mov rcx, rbx
    xcall drain_start
    jmp done

sub_:
    mov r9d, 1
    test [rbx].CONN.flags, F_LINK
    jz @F
    ; a link's SUB body is its handler count; empty, invalid or 0 counts as 1
    movzx eax, byte ptr [rsi+9]
    lea rcx, [rsi+rax+HEAD]
    mov rdx, rdi
    sub rdx, rax
    sub rdx, HEAD
    xcall parse_u32
    mov r9d, 1
    lea rcx, [rax-1]
    cmp rcx, 7FFFFFFEh
    cmovb r9d, eax
@@: mov rcx, rbx
    lea rdx, [rsi+HEAD]
    movzx r8d, byte ptr [rsi+9]
    xcall topics_sub
    jmp done

unsub:
    mov rcx, rbx
    lea rdx, [rsi+HEAD]
    movzx r8d, byte ptr [rsi+9]
    xcall topics_unsub
    jmp done

pub:
    ; r12 = topic, r13d = subscriber index
    lea rcx, [rsi+HEAD]
    movzx edx, byte ptr [rsi+9]
    xcall topic_find
    test rax, rax
    jz done
    mov r12, rax
    xor r13d, r13d
pub_next:
    cmp r13d, [r12].TOPIC.nsubs
    jae done
    mov rax, [r12].TOPIC.subs
    mov ecx, r13d
    shl rcx, 4
    mov rcx, [rax+rcx].SUBENT.conn
    inc r13d
    cmp rcx, rbx
    je pub_next
    ; a message from a link is only delivered to local clients: one broker hop at most
    test [rbx].CONN.flags, F_LINK
    jz @F
    test [rcx].CONN.flags, F_LINK
    jnz pub_next
@@: mov rdx, rsi
    mov r8, rdi
    xcall conn_out
    jmp pub_next

req:
    ; r12 = topic, r13 = chosen handler
    lea rcx, [rsi+HEAD]
    movzx edx, byte ptr [rsi+9]
    xcall topic_find
    test rax, rax
    jz nohandler
    mov r12, rax
    mov rcx, r12
    mov rdx, rbx
    xor r8d, r8d
    xcall topics_pick
    test rax, rax
    jnz picked
    test [rbx].CONN.flags, F_LINK
    jnz from_link
    mov rcx, r12
    mov rdx, rbx
    mov r8d, 1
    xcall topics_pick
    test rax, rax
    jnz picked
    jmp last_resort
from_link:
    ; a request from a link goes back out at most once, and only when our handler just left
    test byte ptr [rsi+4], REROUTED
    jnz last_resort
    mov rcx, r12
    mov rdx, rbx
    mov r8d, 1
    xcall topics_pick
    test rax, rax
    jz last_resort
    or byte ptr [rsi+4], REROUTED
    jmp picked
last_resort:
    mov rcx, r12
    mov rdx, rbx
    mov r8d, 2
    xcall topics_pick
    test rax, rax
    jz nohandler
picked:
    mov r13, rax
    test [r13].CONN.flags, F_LINK
    jnz @F
    and byte ptr [rsi+4], not REROUTED
@@: mov rcx, rbx
    mov edx, [rsi+5]
    bswap edx
    mov r8, r13
    xcall pending_add
    bswap eax
    mov [rsi+5], eax
    mov rcx, r13
    mov rdx, rsi
    mov r8, rdi
    xcall conn_out
    jmp done

nohandler:
    lea rcx, g_msgbuf
    lea rdx, s_nohandler
    mov r8d, NOHANDLER_LEN
    xcall mem_copy
    lea rcx, g_msgbuf + NOHANDLER_LEN
    lea rdx, [rsi+HEAD]
    movzx r8d, byte ptr [rsi+9]
    xcall mem_copy
    movzx r9d, byte ptr [rsi+9]
    add r9d, NOHANDLER_LEN
    mov rcx, rbx
    mov edx, [rsi+5]
    bswap edx
    lea r8, g_msgbuf
    xcall frame_err
    jmp done

close:
    mov rcx, rbx
    xcall conn_close
done:
    EXIT
route endp

end
