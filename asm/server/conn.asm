; Connection lifecycle, receive/send I/O and output batching.
;
; Lifetime: conn_close() closes the socket at once (outstanding I/O completes with an
; error) and queues the conn for logical cleanup, which settle() runs before the next
; wait: unsubscribe, fail/forget its pending requests, unlink. The memory is only freed
; by conn_reap() once refs (posted operations) is 0, so a completion never sees freed memory.
; Until cleanup, a closed conn stays in topic lists; conn_out() drops anything sent to it.
include server.inc

.data
g_conns     dq 0                ; live conns, oldest first, linked through aprev/anext
g_conns_tail dq 0
g_dirty     dq 0                ; conns with queued output, linked through dnext
g_cleanup   dq 0                ; closed conns awaiting cleanup, linked through cnext
g_zombies   dq 0                ; cleaned conns awaiting their last completion
g_nclients  dd 0                ; accepted conns that aren't links (BUS_MAX_CONNECTIONS)
g_maxconn   dd 10000

.code

; mark_dirty(rcx conn) - schedules a flush at the end of this turn. Leaf; clobbers rax.
mark_dirty proc
    test [rcx].CONN.flags, F_DIRTY
    jnz @F
    or [rcx].CONN.flags, F_DIRTY
    mov rax, g_dirty
    mov [rcx].CONN.dnext, rax
    mov g_dirty, rcx
@@: ret
mark_dirty endp

; conn_new(rcx socket) -> rax conn, or 0 if the socket can't join the completion port
; (caller closes it). Clobbers volatiles.
conn_new proc frame
    ENTRY 0, rbx, rsi
    mov rbx, rcx
    xcall loop_attach
    test eax, eax
    jz fail
    mov ecx, sizeof CONN
    xcall mem_zalloc
    mov rsi, rax
    mov [rsi].CONN.sock, rbx
    mov [rsi].CONN.rop.kind, K_RECV
    mov [rsi].CONN.rop.conn, rsi
    mov [rsi].CONN.sop.kind, K_SEND
    mov [rsi].CONN.sop.conn, rsi
    ; appended, so walking from g_conns visits the oldest first (shed moves those first)
    mov rax, g_conns_tail
    mov [rsi].CONN.aprev, rax
    test rax, rax
    jz first
    mov [rax].CONN.anext, rsi
    jmp linked
first:
    mov g_conns, rsi
linked:
    mov g_conns_tail, rsi
    mov rax, rsi
    EXIT
fail:
    xor eax, eax
    EXIT
conn_new endp

; conn_ready(rcx conn) - the transport is ready for frames. Plain mode calls this on
; accept, Noise after the handshake, the cluster when a dialed link connects. In cluster
; mode a client is welcomed with CLUSTER. Clobbers volatiles.
conn_ready proc frame
    ENTRY 0
    or [rcx].CONN.flags, F_READY
    mov rax, g_now
    mov [rcx].CONN.since, rax
    cmp g_cluster, 0
    je done
    test [rcx].CONN.flags, F_LINK
    jnz done
    xcall cluster_welcome
done:
    EXIT
conn_ready endp

; conn_out_raw(rcx conn, rdx bytes, r8 len) - queues bytes that bypass tx_hook (the Noise
; m2). Only valid before any frame is queued: they go straight into the send buffer.
; Clobbers volatiles.
conn_out_raw proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    lea rcx, [rbx].CONN.sbuf
    xcall buf_append
    mov rcx, rbx
    call mark_dirty
    EXIT
conn_out_raw endp

; conn_recv_post(rcx conn) -> eax 1 if a WSARecv is posted, 0 on failure (caller closes).
; Grows the target buffer first: it must never move while the kernel owns it.
; Clobbers volatiles.
conn_recv_post proc frame
    ENTRY 0, rbx, rsi
    mov rbx, rcx
    lea rsi, [rbx].CONN.ibuf
    mov edx, RECV_MIN
    cmp [rbx].CONN.rx_hook, 0
    je plain
    lea rsi, [rbx].CONN.rbuf
    jmp reserve
plain:
    ; a partial frame announces its size; make room for all of it at once
    mov rax, [rbx].CONN.need
    sub rax, [rsi].BUF.len
    jbe reserve
    cmp rax, rdx
    cmova rdx, rax
reserve:
    mov rcx, rsi
    xcall buf_reserve
    mov rcx, [rsi].BUF.len
    add rax, rcx
    mov [rbx].CONN.rop.wb.buf, rax
    mov rax, [rsi].BUF.cap
    sub rax, rcx
    mov ecx, 40000000h
    cmp rax, rcx
    cmova rax, rcx
    mov [rbx].CONN.rop.wb.len, eax
    xor eax, eax
    mov [rbx].CONN.rop.ov.Internal, rax
    mov [rbx].CONN.rop.ov.InternalHigh, rax
    mov qword ptr [rbx].CONN.rop.ov.OffsetLow, rax
    mov [rbx].CONN.rop.ov.hEvent, rax
    mov [rbx].CONN.rop.nflags, eax
    mov rcx, [rbx].CONN.sock
    lea rdx, [rbx].CONN.rop.wb
    mov r8d, 1
    xor r9d, r9d
    lea rax, [rbx].CONN.rop.nflags
    mov [rsp+ARG5], rax
    lea rax, [rbx].CONN.rop.ov
    mov [rsp+ARG6], rax
    mov qword ptr [rsp+ARG7], 0
    xcall WSARecv
    test eax, eax
    jz posted
    xcall WSAGetLastError
    cmp eax, WSA_IO_PENDING
    jne fail
posted:
    inc [rbx].CONN.refs
    or [rbx].CONN.flags, F_RECVING
    mov eax, 1
    EXIT
fail:
    xor eax, eax
    EXIT
conn_recv_post endp

; conn_recv_done(rcx conn, edx bytes, r8 ntstatus) - receive completion. Clobbers volatiles.
conn_recv_done proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    dec [rbx].CONN.refs
    and [rbx].CONN.flags, not F_RECVING
    test [rbx].CONN.flags, F_CLOSED
    jnz done
    test r8, r8
    jnz close
    test edx, edx
    jz peer_done
    mov rax, [rbx].CONN.rx_hook
    test rax, rax
    jnz hooked
    add [rbx].CONN.ibuf.len, rdx
    jmp parse
hooked:
    add [rbx].CONN.rbuf.len, rdx
    mov rcx, rbx
    call rax
    test eax, eax
    jnz close
parse:
    mov rcx, rbx
    xcall frames_parse
    test [rbx].CONN.flags, F_CLOSED
    jnz done
    mov rcx, rbx
    xcall conn_recv_post
    test eax, eax
    jnz done
close:
    mov rcx, rbx
    xcall conn_close
    jmp done
peer_done:
    ; the peer half-closed: like Node (allowHalfOpen off), flush what is queued, then close
    mov rcx, rbx
    xcall conn_end
done:
    EXIT
conn_recv_done endp

; post_send(rcx conn) - posts a WSASend for sbuf[soff..len]; closes the conn on failure.
; Clobbers volatiles.
post_send proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    mov rax, [rbx].CONN.sbuf.data
    add rax, [rbx].CONN.soff
    mov [rbx].CONN.sop.wb.buf, rax
    mov rax, [rbx].CONN.sbuf.len
    sub rax, [rbx].CONN.soff
    mov [rbx].CONN.sop.wb.len, eax
    xor eax, eax
    mov [rbx].CONN.sop.ov.Internal, rax
    mov [rbx].CONN.sop.ov.InternalHigh, rax
    mov qword ptr [rbx].CONN.sop.ov.OffsetLow, rax
    mov [rbx].CONN.sop.ov.hEvent, rax
    mov rcx, [rbx].CONN.sock
    lea rdx, [rbx].CONN.sop.wb
    mov r8d, 1
    xor r9d, r9d
    mov qword ptr [rsp+ARG5], 0
    lea rax, [rbx].CONN.sop.ov
    mov [rsp+ARG6], rax
    mov qword ptr [rsp+ARG7], 0
    xcall WSASend
    test eax, eax
    jz posted
    xcall WSAGetLastError
    cmp eax, WSA_IO_PENDING
    jne fail
posted:
    inc [rbx].CONN.refs
    or [rbx].CONN.flags, F_SENDING
    EXIT
fail:
    mov rcx, rbx
    xcall conn_close
    EXIT
post_send endp

; conn_flush(rcx conn) - sends everything queued in one WSASend unless one is in flight
; (its completion reschedules the flush). Finishes a graceful close once all is written.
; Clobbers volatiles.
conn_flush proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    test [rbx].CONN.flags, F_CLOSED or F_SENDING
    jnz done
    cmp [rbx].CONN.wq.len, 0
    je unqueued
    mov rax, [rbx].CONN.tx_hook
    test rax, rax
    jz plain
    mov rcx, rbx
    call rax
    test eax, eax
    jnz close
    jmp send
plain:
    cmp [rbx].CONN.sbuf.len, 0
    je swap
    lea rcx, [rbx].CONN.sbuf
    mov rdx, [rbx].CONN.wq.data
    mov r8, [rbx].CONN.wq.len
    xcall buf_append
    mov [rbx].CONN.wq.len, 0
    jmp send
unqueued:
    cmp [rbx].CONN.sbuf.len, 0
    je empty
    jmp send
swap:
    ; sbuf is drained here, so the queue's storage becomes the send buffer as is
    mov rax, [rbx].CONN.wq.data
    mov rcx, [rbx].CONN.sbuf.data
    mov [rbx].CONN.sbuf.data, rax
    mov [rbx].CONN.wq.data, rcx
    mov rax, [rbx].CONN.wq.len
    mov [rbx].CONN.sbuf.len, rax
    mov [rbx].CONN.wq.len, 0
    mov rax, [rbx].CONN.wq.cap
    mov rcx, [rbx].CONN.sbuf.cap
    mov [rbx].CONN.sbuf.cap, rax
    mov [rbx].CONN.wq.cap, rcx
send:
    mov [rbx].CONN.soff, 0
    mov rcx, rbx
    xcall post_send
    jmp done
empty:
    test [rbx].CONN.flags, F_ENDING
    jz done
    mov rcx, [rbx].CONN.sock
    mov edx, SD_SEND
    xcall shutdown
close:
    mov rcx, rbx
    xcall conn_close
done:
    EXIT
conn_flush endp

; conn_send_done(rcx conn, edx bytes, r8 ntstatus) - send completion. Clobbers volatiles.
conn_send_done proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    dec [rbx].CONN.refs
    and [rbx].CONN.flags, not F_SENDING
    test [rbx].CONN.flags, F_CLOSED
    jnz done
    test r8, r8
    jnz close
    add [rbx].CONN.soff, rdx
    mov rax, [rbx].CONN.soff
    cmp rax, [rbx].CONN.sbuf.len
    jae drained
    mov rcx, rbx
    xcall post_send
    jmp done
drained:
    mov [rbx].CONN.sbuf.len, 0
    mov [rbx].CONN.soff, 0
    cmp [rbx].CONN.sbuf.cap, SBUF_KEEP
    jbe @F
    ; a burst must not pin its peak buffer for the life of the connection
    lea rcx, [rbx].CONN.sbuf
    xcall buf_free
@@: cmp [rbx].CONN.wq.len, 0
    jne more
    test [rbx].CONN.flags, F_ENDING
    jz done
more:
    mov rcx, rbx
    call mark_dirty
    jmp done
close:
    mov rcx, rbx
    xcall conn_close
done:
    EXIT
conn_send_done endp

; conn_out(rcx conn, rdx frame, r8 len) - queues a frame. A peer with more than
; MAX_BUFFERED bytes unwritten is closed instead of buffered without bound. Clobbers volatiles.
conn_out proc frame
    ENTRY 0, rbx, rsi, rdi
    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8
    test [rbx].CONN.flags, F_CLOSED or F_ENDING
    jnz done
    mov rax, [rbx].CONN.wq.len
    add rax, [rbx].CONN.sbuf.len
    sub rax, [rbx].CONN.soff
    cmp rax, MAX_BUFFERED
    ja slow
    inc [rbx].CONN.frames_out
    add [rbx].CONN.bytes_out, rdi
    lea rcx, [rbx].CONN.wq
    mov rdx, rsi
    mov r8, rdi
    xcall buf_append
    mov rcx, rbx
    call mark_dirty
done:
    EXIT
slow:
    mov rcx, rbx
    xcall conn_close
    EXIT
conn_out endp

; conn_close(rcx conn) - closes immediately; cleanup is deferred to settle(). Idempotent.
; Unless the close is the end of a graceful conn_end, it is abortive (RST): queued output is
; discarded anyway, and a peer that isn't reading would never notice a FIN queued behind
; unread bytes. Clobbers volatiles.
conn_close proc frame
    ENTRY 16, rbx
    mov rbx, rcx
    test [rbx].CONN.flags, F_CLOSED
    jnz done
    or [rbx].CONN.flags, F_CLOSED
    test [rbx].CONN.flags, F_ENDING
    jnz @F
    mov dword ptr [rsp+LOC], 1      ; linger {l_onoff = 1, l_linger = 0}
    mov rcx, [rbx].CONN.sock
    mov edx, SOL_SOCKET
    mov r8d, SO_LINGER
    lea r9, [rsp+LOC]
    mov qword ptr [rsp+ARG5], 4
    xcall setsockopt
@@: mov rcx, [rbx].CONN.sock
    xcall closesocket
    mov rax, g_cleanup
    mov [rbx].CONN.cnext, rax
    mov g_cleanup, rbx
done:
    EXIT
conn_close endp

; conn_end(rcx conn) - graceful close: stop queueing, flush, half-close, close.
; Clobbers volatiles.
conn_end proc frame
    ENTRY 0
    test [rcx].CONN.flags, F_CLOSED or F_ENDING
    jnz done
    or [rcx].CONN.flags, F_ENDING
    call mark_dirty
done:
    EXIT
conn_end endp

; conn_uncount(rcx conn) - takes a conn out of the connection-cap count (it closed, or
; turned out to be a broker link). Leaf.
conn_uncount proc
    test [rcx].CONN.flags, F_COUNTED
    jz @F
    and [rcx].CONN.flags, not F_COUNTED
    dec g_nclients
@@: ret
conn_uncount endp

; conn_cleanup(rcx conn) - logical removal of a closed conn; moves it to the zombie list.
; Clobbers volatiles.
conn_cleanup proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    xcall topics_drop_all
    mov rcx, rbx
    xcall pending_conn_gone
    mov rcx, rbx
    xcall timer_clear
    mov rcx, rbx
    call conn_uncount
    test [rbx].CONN.flags, F_LINK
    jz unlink
    cmp g_cluster, 0
    je unlink
    mov rcx, rbx
    xcall cluster_closed
unlink:
    mov rax, [rbx].CONN.aprev
    mov rcx, [rbx].CONN.anext
    test rax, rax
    jz head
    mov [rax].CONN.anext, rcx
    jmp @F
head:
    mov g_conns, rcx
@@: test rcx, rcx
    jz tail
    mov [rcx].CONN.aprev, rax
    jmp @F
tail:
    mov g_conns_tail, rax
@@: mov rax, g_zombies
    mov [rbx].CONN.cnext, rax
    mov g_zombies, rbx
    EXIT
conn_cleanup endp

; conn_reap() - frees zombies whose last completion has been dequeued. Clobbers volatiles.
; rsi = address of the link pointing at rbx
conn_reap proc frame
    ENTRY 0, rbx, rsi
    lea rsi, g_zombies
next:
    mov rbx, [rsi]
    test rbx, rbx
    jz done
    cmp [rbx].CONN.refs, 0
    je free
    lea rsi, [rbx].CONN.cnext
    jmp next
free:
    mov rax, [rbx].CONN.cnext
    mov [rsi], rax
    lea rcx, [rbx].CONN.ibuf
    xcall buf_free
    lea rcx, [rbx].CONN.rbuf
    xcall buf_free
    lea rcx, [rbx].CONN.wq
    xcall buf_free
    lea rcx, [rbx].CONN.sbuf
    xcall buf_free
    mov rcx, [rbx].CONN.topics
    xcall mem_free
    mov rcx, [rbx].CONN.session
    test rcx, rcx
    jz @F
    xcall noise_free
@@: mov rcx, [rbx].CONN.hs
    test rcx, rcx
    jz @F
    xcall noise_free
@@: mov rcx, rbx
    xcall mem_free
    jmp next
done:
    EXIT
conn_reap endp

; conn_timer(rcx conn) - a conn timer is due. Clobbers volatiles.
conn_timer proc frame
    ENTRY 0
    ; not ready when due = the handshake deadline passed; failures close silently
    test [rcx].CONN.flags, F_READY
    jnz @F
    xcall conn_close
    EXIT
@@: test [rcx].CONN.flags, F_DRAINING
    jz idle
    xcall drain_tick
    EXIT
idle:
    call timer_clear
    EXIT
conn_timer endp

end
