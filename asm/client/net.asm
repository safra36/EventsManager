; Client connections: address resolution, ConnectEx, overlapped receive/send, output
; flushing and the close/cleanup/reap lifecycle.
;
; Lifetime (as in the broker): cc_close closes the socket at once and queues the CC for
; cleanup, which settle() runs between turns (fails its calls, tells the client). The memory
; is freed by cc_reap only when no overlapped operation is outstanding (refs = 0).
include internal.inc

.data
align 8
g_connectex dq 0
g_cxguid    dd 25A207B9h
            dw 0DDF3h, 4660h
            db 8Eh, 0E9h, 76h, 0E5h, 8Ch, 74h, 06h, 3Eh

.code

; addr_parse(rcx zstr "host:port", rdx SOCKADDR_IN*) -> eax 1 ok, 0 invalid/unresolvable.
; Dotted IPv4 is parsed directly; anything else goes through getaddrinfo (blocking, rare).
; Clobbers volatiles.
; rbx = sockaddr, rsi = string, rdi = colon index, r12 = string length
addr_parse proc private frame
    ENTRY 304, rbx, rsi, rdi, r12, r13
    mov rbx, rdx
    mov rsi, rcx
    xcall str_len
    mov r12, rax
    mov rdi, rax
@@: test rdi, rdi
    jz bad
    dec rdi
    cmp byte ptr [rsi+rdi], ':'
    jne @B
    lea rcx, [rsi+rdi+1]
    mov rdx, r12
    sub rdx, rdi
    dec rdx
    call parse_u32
    test eax, eax
    jz bad
    cmp rax, 65535
    ja bad
    xchg al, ah
    mov [rbx].SOCKADDR_IN.port, ax
    mov [rbx].SOCKADDR_IN.family, AF_INET
    mov qword ptr [rbx].SOCKADDR_IN.zero, 0
    ; dotted quad: r8 = position, r9d = address being built, r10d = octets, r11d = octet
    xor r8d, r8d
    xor r9d, r9d
    xor r10d, r10d
octet:
    xor r11d, r11d
    xor ecx, ecx
digit:
    cmp r8, rdi
    jae endoct
    movzx eax, byte ptr [rsi+r8]
    sub eax, '0'
    cmp eax, 9
    ja endoct
    imul r11d, r11d, 10
    add r11d, eax
    inc ecx
    inc r8
    cmp r11d, 255
    ja resolve
    jmp digit
endoct:
    test ecx, ecx
    jz resolve
    shl r9d, 8
    or r9d, r11d
    inc r10d
    cmp r8, rdi
    jae quaddone
    cmp byte ptr [rsi+r8], '.'
    jne resolve
    inc r8
    cmp r10d, 4
    jb octet
    jmp resolve
quaddone:
    cmp r10d, 4
    jne resolve
    bswap r9d
    mov [rbx].SOCKADDR_IN.sin_addr, r9d
    mov eax, 1
    EXIT
resolve:
    ; host name: NUL-terminated copy in locals[64..], hints in locals[0..47]
    cmp rdi, 230
    ja bad
    lea rcx, [rsp+LOC+64]
    mov rdx, rsi
    mov r8, rdi
    xcall mem_copy
    mov byte ptr [rsp+LOC+64+rdi], 0
    lea rcx, [rsp+LOC]
    xor eax, eax
    mov [rcx], rax
    mov [rcx+8], rax
    mov [rcx+16], rax
    mov [rcx+24], rax
    mov [rcx+32], rax
    mov [rcx+40], rax
    mov dword ptr [rcx+4], AF_INET
    mov dword ptr [rcx+8], SOCK_STREAM
    lea rcx, [rsp+LOC+64]
    xor edx, edx
    lea r8, [rsp+LOC]
    lea r9, [rsp+LOC+56]
    xcall getaddrinfo
    test eax, eax
    jnz bad
    mov rcx, [rsp+LOC+56]
    mov rax, [rcx+32]               ; ai_addr
    mov eax, [rax+4]                ; sin_addr
    mov [rbx].SOCKADDR_IN.sin_addr, eax
    xcall freeaddrinfo
    mov eax, 1
    EXIT
bad:
    xor eax, eax
    EXIT
addr_parse endp

; sock_setint(rcx sock, edx level, r8d opt, r9d value). Clobbers volatiles.
sock_setint proc private frame
    ENTRY 16
    mov [rsp+LOC], r9d
    lea r9, [rsp+LOC]
    mov qword ptr [rsp+ARG5], 4
    xcall setsockopt
    EXIT
sock_setint endp

; cc_open(rcx client, rdx addr zstr, r8d purpose) -> rax cc, or 0 if the address is invalid
; or no socket could be created. Once a CC is returned, failure is reported asynchronously
; through client_conn_closed. Clobbers volatiles.
; rbx = client, rsi = addr, edi = purpose, r12 = socket, r13 = cc
cc_open proc frame
    ENTRY 48, rbx, rsi, rdi, r12, r13
    mov rbx, rcx
    mov rsi, rdx
    mov edi, r8d
    mov rcx, rsi
    lea rdx, [rsp+LOC]
    xcall addr_parse
    test eax, eax
    jz fail
    mov ecx, AF_INET
    mov edx, SOCK_STREAM
    mov r8d, IPPROTO_TCP
    xor r9d, r9d
    mov qword ptr [rsp+ARG5], 0
    mov qword ptr [rsp+ARG6], WSA_FLAG_OVERLAPPED
    xcall WSASocketW
    cmp rax, INVALID_SOCKET
    je fail
    mov r12, rax
    ; buffer sizes must be set before the SYN for the window scale to cover them
    mov rcx, r12
    mov edx, IPPROTO_TCP
    mov r8d, TCP_NODELAY
    mov r9d, 1
    xcall sock_setint
    mov rcx, r12
    mov edx, SOL_SOCKET
    mov r8d, SO_SNDBUF
    mov r9d, SOCK_BUF
    xcall sock_setint
    mov rcx, r12
    mov edx, SOL_SOCKET
    mov r8d, SO_RCVBUF
    mov r9d, SOCK_BUF
    xcall sock_setint
    ; ConnectEx requires a bound socket
    xor eax, eax
    mov [rsp+LOC+16], rax
    mov [rsp+LOC+24], rax
    mov word ptr [rsp+LOC+16], AF_INET
    mov rcx, r12
    lea rdx, [rsp+LOC+16]
    mov r8d, sizeof SOCKADDR_IN
    xcall bind
    test eax, eax
    jnz closefail
    cmp g_connectex, 0
    jne @F
    mov rcx, r12
    mov edx, SIO_GET_EXTENSION_FUNCTION_POINTER
    lea r8, g_cxguid
    mov r9d, 16
    lea rax, g_connectex
    mov [rsp+ARG5], rax
    mov qword ptr [rsp+ARG6], 8
    lea rax, [rsp+LOC+32]
    mov [rsp+ARG7], rax
    mov qword ptr [rsp+ARG8], 0
    mov qword ptr [rsp+ARG9], 0
    xcall WSAIoctl
    test eax, eax
    jnz closefail
@@: mov rcx, r12
    mov rdx, g_iocp
    xor r8d, r8d
    xor r9d, r9d
    xcall CreateIoCompletionPort
    test rax, rax
    jz closefail
    mov ecx, sizeof CC
    xcall mem_zalloc
    mov r13, rax
    mov [r13].CC.sock, r12
    mov [r13].CC.owner, rbx
    mov [r13].CC.purpose, edi
    mov [r13].CC.rop.kind, K_RECV
    mov [r13].CC.rop.conn, r13
    mov [r13].CC.sop.kind, K_CONNECT
    mov [r13].CC.sop.conn, r13
    mov rcx, rsi
    call str_len
    lea rcx, [rax+1]
    mov rdi, rcx
    xcall mem_alloc
    mov [r13].CC.raddr, rax
    mov rcx, rax
    mov rdx, rsi
    mov r8, rdi
    xcall mem_copy
    mov rax, [rbx].CLIENT.conns
    mov [r13].CC.lnext, rax
    test rax, rax
    jz @F
    mov [rax].CC.lprev, r13
@@: mov [rbx].CLIENT.conns, r13
    ; covers a silent peer during connect and handshake; client_conn_ready disarms it
    lea rcx, [r13].CC.dtimer
    mov edx, HS_TIMEOUT
    lea r8, cc_close
    mov r9, r13
    call bus_timer_start
    mov rcx, r12
    lea rdx, [rsp+LOC]
    mov r8d, sizeof SOCKADDR_IN
    xor r9d, r9d
    mov qword ptr [rsp+ARG5], 0
    mov qword ptr [rsp+ARG6], 0
    lea rax, [r13].CC.sop.ov
    mov [rsp+ARG7], rax
    xcall g_connectex
    test eax, eax
    jnz posted
    xcall WSAGetLastError
    cmp eax, WSA_IO_PENDING
    je posted
    mov rcx, r13
    xcall cc_close
    mov rax, r13
    EXIT
posted:
    inc [r13].CC.refs
    mov rax, r13
    EXIT
closefail:
    mov rcx, r12
    xcall closesocket
fail:
    xor eax, eax
    EXIT
cc_open endp

; cc_connect_done(rcx cc, edx bytes, r8 status) - ConnectEx completion. Clobbers volatiles.
cc_connect_done proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    dec [rbx].CC.refs
    test [rbx].CC.flags, F_CLOSED
    jnz done
    test r8, r8
    jnz close
    ; without this, shutdown() and getpeername() fail on the socket
    mov rcx, [rbx].CC.sock
    mov edx, SOL_SOCKET
    mov r8d, SO_UPDATE_CONNECT_CONTEXT
    xor r9d, r9d
    mov qword ptr [rsp+ARG5], 0
    xcall setsockopt
    mov [rbx].CC.sop.kind, K_SEND
    mov rax, [rbx].CC.owner
    cmp [rax].CLIENT.secure, 0
    je plain
    or [rbx].CC.flags, F_SECURE
    mov rcx, rbx
    xcall sec_start
    test eax, eax
    jnz close
    jmp recv
plain:
    or [rbx].CC.flags, F_READY
    mov rcx, rbx
    xcall client_conn_ready
    test [rbx].CC.flags, F_CLOSED
    jnz done
recv:
    mov rcx, rbx
    xcall cc_post_recv
    test eax, eax
    jnz done
close:
    mov rcx, rbx
    xcall cc_close
done:
    EXIT
cc_connect_done endp

; cc_post_recv(rcx cc) -> eax 1 posted / 0 failed (caller closes). The target buffer is
; grown first: it must never move while the kernel owns it. Clobbers volatiles.
cc_post_recv proc frame
    ENTRY 0, rbx, rsi
    mov rbx, rcx
    mov edx, RECV_MIN
    test [rbx].CC.flags, F_SECURE
    jz plain
    lea rsi, [rbx].CC.rbuf
    jmp reserve
plain:
    lea rsi, [rbx].CC.ibuf
    ; a partial frame announces its size; make room for all of it at once
    mov rax, [rbx].CC.need
    sub rax, [rsi].BUF.len
    jbe reserve
    cmp rax, rdx
    cmova rdx, rax
reserve:
    mov rcx, rsi
    xcall buf_reserve
    mov rcx, [rsi].BUF.len
    add rax, rcx
    mov [rbx].CC.rop.wb.buf, rax
    mov rax, [rsi].BUF.cap
    sub rax, rcx
    mov ecx, 40000000h
    cmp rax, rcx
    cmova rax, rcx
    mov [rbx].CC.rop.wb.len, eax
    xor eax, eax
    mov [rbx].CC.rop.ov.Internal, rax
    mov [rbx].CC.rop.ov.InternalHigh, rax
    mov qword ptr [rbx].CC.rop.ov.OffsetLow, rax
    mov [rbx].CC.rop.ov.hEvent, rax
    mov [rbx].CC.rop.nflags, eax
    mov rcx, [rbx].CC.sock
    lea rdx, [rbx].CC.rop.wb
    mov r8d, 1
    xor r9d, r9d
    lea rax, [rbx].CC.rop.nflags
    mov [rsp+ARG5], rax
    lea rax, [rbx].CC.rop.ov
    mov [rsp+ARG6], rax
    mov qword ptr [rsp+ARG7], 0
    xcall WSARecv
    test eax, eax
    jz posted
    xcall WSAGetLastError
    cmp eax, WSA_IO_PENDING
    jne fail
posted:
    inc [rbx].CC.refs
    or [rbx].CC.flags, F_RECVING
    mov eax, 1
    EXIT
fail:
    xor eax, eax
    EXIT
cc_post_recv endp

; cc_recv_done(rcx cc, edx bytes, r8 status) - receive completion. Clobbers volatiles.
cc_recv_done proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    dec [rbx].CC.refs
    and [rbx].CC.flags, not F_RECVING
    test [rbx].CC.flags, F_CLOSED
    jnz done
    test r8, r8
    jnz close
    test edx, edx
    jz close
    test [rbx].CC.flags, F_SECURE
    jnz secure
    add [rbx].CC.ibuf.len, rdx
    jmp parse
secure:
    add [rbx].CC.rbuf.len, rdx
    mov rcx, rbx
    xcall sec_rx
    test eax, eax
    jnz close
    test [rbx].CC.flags, F_CLOSED
    jnz done
parse:
    test [rbx].CC.flags, F_READY
    jz repost
    mov rcx, rbx
    xcall frames_parse
    test [rbx].CC.flags, F_CLOSED
    jnz done
repost:
    mov rcx, rbx
    xcall cc_post_recv
    test eax, eax
    jnz done
close:
    mov rcx, rbx
    xcall cc_close
done:
    EXIT
cc_recv_done endp

; post_send(rcx cc) - posts a WSASend for sbuf[soff..len]; closes the CC on failure.
; Clobbers volatiles.
post_send proc private frame
    ENTRY 0, rbx
    mov rbx, rcx
    mov rax, [rbx].CC.sbuf.data
    add rax, [rbx].CC.soff
    mov [rbx].CC.sop.wb.buf, rax
    mov rax, [rbx].CC.sbuf.len
    sub rax, [rbx].CC.soff
    mov [rbx].CC.sop.wb.len, eax
    xor eax, eax
    mov [rbx].CC.sop.ov.Internal, rax
    mov [rbx].CC.sop.ov.InternalHigh, rax
    mov qword ptr [rbx].CC.sop.ov.OffsetLow, rax
    mov [rbx].CC.sop.ov.hEvent, rax
    mov rcx, [rbx].CC.sock
    lea rdx, [rbx].CC.sop.wb
    mov r8d, 1
    xor r9d, r9d
    mov qword ptr [rsp+ARG5], 0
    lea rax, [rbx].CC.sop.ov
    mov [rsp+ARG6], rax
    mov qword ptr [rsp+ARG7], 0
    xcall WSASend
    test eax, eax
    jz posted
    xcall WSAGetLastError
    cmp eax, WSA_IO_PENDING
    jne fail
posted:
    inc [rbx].CC.refs
    or [rbx].CC.flags, F_SENDING
    EXIT
fail:
    mov rcx, rbx
    xcall cc_close
    EXIT
post_send endp

; cc_flush(rcx cc) - hands everything queued to one WSASend unless one is in flight (its
; completion reschedules the flush); finishes a graceful close once all is written.
; Clobbers volatiles.
cc_flush proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    test [rbx].CC.flags, F_CLOSED or F_SENDING
    jnz done
    cmp [rbx].CC.wq.len, 0
    je unqueued
    test [rbx].CC.flags, F_SECURE
    jz plain
    mov rcx, rbx
    xcall sec_tx
    test eax, eax
    jnz close
    jmp send
plain:
    cmp [rbx].CC.sbuf.len, 0
    je swap
    lea rcx, [rbx].CC.sbuf
    mov rdx, [rbx].CC.wq.data
    mov r8, [rbx].CC.wq.len
    xcall buf_append
    mov [rbx].CC.wq.len, 0
    jmp send
unqueued:
    cmp [rbx].CC.sbuf.len, 0
    je empty
    jmp send
swap:
    ; sbuf is drained, so the queue's storage becomes the send buffer as is
    mov rax, [rbx].CC.wq.data
    mov rcx, [rbx].CC.sbuf.data
    mov [rbx].CC.sbuf.data, rax
    mov [rbx].CC.wq.data, rcx
    mov rax, [rbx].CC.wq.len
    mov [rbx].CC.sbuf.len, rax
    mov [rbx].CC.wq.len, 0
    mov rax, [rbx].CC.wq.cap
    mov rcx, [rbx].CC.sbuf.cap
    mov [rbx].CC.sbuf.cap, rax
    mov [rbx].CC.wq.cap, rcx
send:
    mov [rbx].CC.soff, 0
    mov rcx, rbx
    xcall post_send
    jmp done
empty:
    test [rbx].CC.flags, F_ENDING
    jz done
    mov rcx, [rbx].CC.sock
    mov edx, SD_SEND
    xcall shutdown
close:
    mov rcx, rbx
    xcall cc_close
done:
    EXIT
cc_flush endp

; cc_send_done(rcx cc, edx bytes, r8 status) - send completion. Clobbers volatiles.
cc_send_done proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    dec [rbx].CC.refs
    and [rbx].CC.flags, not F_SENDING
    test [rbx].CC.flags, F_CLOSED
    jnz done
    test r8, r8
    jnz close
    add [rbx].CC.soff, rdx
    mov rax, [rbx].CC.soff
    cmp rax, [rbx].CC.sbuf.len
    jae drained
    mov rcx, rbx
    xcall post_send
    jmp done
drained:
    mov [rbx].CC.sbuf.len, 0
    mov [rbx].CC.soff, 0
    ; a burst must not pin its peak buffers for the life of the connection
    cmp [rbx].CC.sbuf.cap, BUF_KEEP
    jbe @F
    lea rcx, [rbx].CC.sbuf
    xcall buf_free
@@: cmp [rbx].CC.wq.len, 0
    jne more
    cmp [rbx].CC.wq.cap, BUF_KEEP
    jbe @F
    lea rcx, [rbx].CC.wq
    xcall buf_free
@@: test [rbx].CC.flags, F_ENDING
    jz done
more:
    mov rcx, rbx
    call mark_dirty
    jmp done
close:
    mov rcx, rbx
    xcall cc_close
done:
    EXIT
cc_send_done endp

; cc_close(rcx cc) - closes now (abortive unless ending gracefully); cleanup is deferred to
; settle(). Idempotent. Clobbers volatiles.
cc_close proc frame
    ENTRY 16, rbx
    mov rbx, rcx
    test [rbx].CC.flags, F_CLOSED
    jnz done
    or [rbx].CC.flags, F_CLOSED
    test [rbx].CC.flags, F_ENDING
    jnz @F
    mov dword ptr [rsp+LOC], 1      ; linger {l_onoff = 1, l_linger = 0}
    mov rcx, [rbx].CC.sock
    mov edx, SOL_SOCKET
    mov r8d, SO_LINGER
    lea r9, [rsp+LOC]
    mov qword ptr [rsp+ARG5], 4
    xcall setsockopt
@@: mov rcx, [rbx].CC.sock
    xcall closesocket
    mov rax, g_cleanup
    mov [rbx].CC.cnext, rax
    mov g_cleanup, rbx
done:
    EXIT
cc_close endp

; cc_end(rcx cc) - graceful close: flush, half-close, close. Clobbers volatiles.
cc_end proc frame
    ENTRY 0
    test [rcx].CC.flags, F_CLOSED or F_ENDING
    jnz done
    or [rcx].CC.flags, F_ENDING
    call mark_dirty
done:
    EXIT
cc_end endp

; cc_cleanup(rcx cc) - logical removal of a closed CC; moves it to the zombie list.
; Clobbers volatiles.
cc_cleanup proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    lea rcx, [rbx].CC.dtimer
    call bus_timer_stop
    mov rcx, rbx
    xcall client_conn_closed
    mov rdx, [rbx].CC.owner
    mov rax, [rbx].CC.lprev
    mov rcx, [rbx].CC.lnext
    test rax, rax
    jz head
    mov [rax].CC.lnext, rcx
    jmp @F
head:
    mov [rdx].CLIENT.conns, rcx
@@: test rcx, rcx
    jz @F
    mov [rcx].CC.lprev, rax
@@: mov rax, g_zombies
    mov [rbx].CC.cnext, rax
    mov g_zombies, rbx
    EXIT
cc_cleanup endp

; free_secret(rcx ptr or 0, edx size) - wipes and frees key material. Clobbers volatiles.
free_secret proc private frame
    ENTRY 0, rbx
    mov rbx, rcx
    test rcx, rcx
    jz done
    xcall cr_wipe
    mov rcx, rbx
    xcall mem_free
done:
    EXIT
free_secret endp

; cc_reap() - frees zombies whose last completion has been dequeued. Clobbers volatiles.
; rsi = address of the link pointing at rbx
cc_reap proc frame
    ENTRY 0, rbx, rsi
    lea rsi, g_zombies
next:
    mov rbx, [rsi]
    test rbx, rbx
    jz done
    cmp [rbx].CC.refs, 0
    je free
    lea rsi, [rbx].CC.cnext
    jmp next
free:
    mov rax, [rbx].CC.cnext
    mov [rsi], rax
    lea rcx, [rbx].CC.ibuf
    xcall buf_free
    lea rcx, [rbx].CC.rbuf
    xcall buf_free
    lea rcx, [rbx].CC.wq
    xcall buf_free
    lea rcx, [rbx].CC.sbuf
    xcall buf_free
    mov rcx, [rbx].CC.raddr
    xcall mem_free
    mov rcx, [rbx].CC.hs
    mov edx, CR_NOISE_HS_SIZE
    xcall free_secret
    mov rcx, [rbx].CC.txcs
    mov edx, CR_NOISE_CS_SIZE
    xcall free_secret
    mov rcx, [rbx].CC.rxcs
    mov edx, CR_NOISE_CS_SIZE
    xcall free_secret
    mov rcx, rbx
    xcall mem_free
    jmp next
done:
    EXIT
cc_reap endp

end
