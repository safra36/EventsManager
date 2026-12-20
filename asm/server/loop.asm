; Single-threaded IOCP event loop: completions, timers, deferred cleanup and output flushing.
;
; One turn: run due timers -> settle (logical cleanup of closed conns, flush every dirty
; conn; repeat until both lists are empty) -> free conns with no I/O left -> re-arm accepts
; -> block in GetQueuedCompletionStatusEx until the next timer -> dispatch the batch.
; Everything queued while dispatching a batch leaves in one WSASend per connection.
include server.inc

.data
g_iocp      dq 0
g_now       dq 0
g_frames    dq 0                ; broker totals, inbound
g_bytes     dq 0
g_timers    dq 0                ; CONN list linked through tprev/tnext
g_sweep_due dq 0
s_iocp      db "fatal: CreateIoCompletionPort failed", 0

.data?
align 16
g_entries   OVERLAPPED_ENTRY BATCH dup(<>)
g_nentries  dd ?

.code

; loop_init() - creates the completion port and arms the pending sweep. Clobbers volatiles.
loop_init proc frame
    ENTRY 0
    mov rcx, INVALID_HANDLE
    xor edx, edx
    xor r8d, r8d
    mov r9d, 1
    xcall CreateIoCompletionPort
    test rax, rax
    jz fail
    mov g_iocp, rax
    xcall clock_update
    mov rax, g_now
    add rax, SWEEP_EVERY
    mov g_sweep_due, rax
    EXIT
fail:
    lea rcx, s_iocp
    xcall fatal
loop_init endp

; loop_attach(rcx handle) -> eax nonzero on success. Completion key is unused: every
; OVERLAPPED is embedded in an OP that says what it is. Clobbers volatiles.
loop_attach proc frame
    ENTRY 0
    mov rdx, g_iocp
    xor r8d, r8d
    xor r9d, r9d
    xcall CreateIoCompletionPort
    test rax, rax
    setnz al
    movzx eax, al
    EXIT
loop_attach endp

; clock_update() - refreshes g_now (ms). Clobbers volatiles.
clock_update proc frame
    ENTRY 0
    xcall GetTickCount64
    mov g_now, rax
    EXIT
clock_update endp

; timer_set(rcx conn, rdx due_ms) - (re)arms the conn's timer. Leaf; clobbers rax.
timer_set proc
    mov [rcx].CONN.due, rdx
    test [rcx].CONN.flags, F_TIMER
    jnz done
    or [rcx].CONN.flags, F_TIMER
    mov [rcx].CONN.tprev, 0
    mov rax, g_timers
    mov [rcx].CONN.tnext, rax
    test rax, rax
    jz @F
    mov [rax].CONN.tprev, rcx
@@: mov g_timers, rcx
done:
    ret
timer_set endp

; timer_clear(rcx conn) - disarms the conn's timer if set. Leaf; clobbers rax, rdx.
timer_clear proc
    test [rcx].CONN.flags, F_TIMER
    jz done
    and [rcx].CONN.flags, not F_TIMER
    mov rax, [rcx].CONN.tprev
    mov rdx, [rcx].CONN.tnext
    test rax, rax
    jz head
    mov [rax].CONN.tnext, rdx
    jmp @F
head:
    mov g_timers, rdx
@@: test rdx, rdx
    jz done
    mov [rdx].CONN.tprev, rax
done:
    ret
timer_clear endp

; timers_run() - pending sweep and per-conn timers that are due. A callback may only
; unlink its own conn, so the successor is read first. Clobbers volatiles.
timers_run proc frame
    ENTRY 0, rbx, rsi
    mov rax, g_now
    cmp rax, g_sweep_due
    jb conns
    add rax, SWEEP_EVERY
    mov g_sweep_due, rax
    xcall pending_sweep
conns:
    xcall cluster_poll
    mov rbx, g_timers
next:
    test rbx, rbx
    jz done
    mov rsi, [rbx].CONN.tnext
    mov rax, [rbx].CONN.due
    cmp rax, g_now
    ja skip
    mov rcx, rbx
    xcall conn_timer
skip:
    mov rbx, rsi
    jmp next
done:
    EXIT
timers_run endp

; timers_wait() -> eax ms until the earliest timer (0 if overdue). Leaf; clobbers rax, rcx, rdx, r8.
timers_wait proc
    call cluster_next
    mov r8, rax
    mov rax, g_sweep_due
    cmp r8, rax
    cmovb rax, r8
    mov rcx, g_timers
@@: test rcx, rcx
    jz have
    mov rdx, [rcx].CONN.due
    cmp rdx, rax
    cmovb rax, rdx
    mov rcx, [rcx].CONN.tnext
    jmp @B
have:
    sub rax, g_now
    jae @F
    xor eax, eax
@@: ret
timers_wait endp

; settle() - cleans up closed conns and flushes dirty ones until neither list has work;
; cleanup queues ERR frames and a failed flush closes a conn, so each can feed the other.
settle proc frame
    ENTRY 0, rbx
again:
    mov rbx, g_cleanup
    test rbx, rbx
    jz flush
    mov rax, [rbx].CONN.cnext
    mov g_cleanup, rax
    mov rcx, rbx
    xcall conn_cleanup
    jmp again
flush:
    mov rbx, g_dirty
    test rbx, rbx
    jz check
    mov rax, [rbx].CONN.dnext
    mov g_dirty, rax
    and [rbx].CONN.flags, not F_DIRTY
    mov rcx, rbx
    xcall conn_flush
    jmp flush
check:
    cmp g_cleanup, 0
    jne again
    cmp g_dirty, 0
    jne again
    EXIT
settle endp

; loop_run() - runs the broker forever. Does not return.
; rbx = entry cursor, rsi = entries left
loop_run proc frame
    ENTRY 0, rbx, rsi
turn:
    xcall clock_update
    xcall timers_run
    xcall settle
    xcall conn_reap
    xcall accept_rearm
    xcall timers_wait
    mov rcx, g_iocp
    lea rdx, g_entries
    mov r8d, BATCH
    lea r9, g_nentries
    mov [rsp+ARG5], rax
    mov qword ptr [rsp+ARG6], 0
    xcall GetQueuedCompletionStatusEx
    test eax, eax
    jz turn
    xcall clock_update
    lea rbx, g_entries
    mov esi, g_nentries
dispatch:
    test esi, esi
    jz turn
    mov rcx, [rbx].OVERLAPPED_ENTRY.ovl
    mov edx, [rbx].OVERLAPPED_ENTRY.nbytes
    mov r8, [rcx].OP.ov.Internal
    mov eax, [rcx].OP.kind
    cmp eax, K_RECV
    je recv
    cmp eax, K_SEND
    je send
    cmp eax, K_CONNECT
    je connect
    cmp eax, K_RESOLVE
    je resolve
    cmp eax, K_ACCEPT
    jne next
    xcall accept_done
    jmp next
connect:
    mov rcx, [rcx].OP.conn
    xcall link_connect_done
    jmp next
resolve:
    xcall resolve_done
    jmp next
recv:
    mov rcx, [rcx].OP.conn
    xcall conn_recv_done
    jmp next
send:
    mov rcx, [rcx].OP.conn
    xcall conn_send_done
next:
    add rbx, sizeof OVERLAPPED_ENTRY
    dec esi
    jmp dispatch
    EXIT
loop_run endp

end
