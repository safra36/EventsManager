; Client event loop: one IOCP shared by every client instance in the process, timers,
; deferred cleanup and per-turn output batching (everything queued during a turn leaves in
; one WSASend per connection).
include internal.inc

.data
g_iocp      dq 0
g_now       dq 0
g_timers    dq 0                ; BUS_TIMER list
g_dirty     dq 0                ; CC list through dnext
g_cleanup   dq 0                ; closed CCs awaiting cleanup, through cnext
g_zombies   dq 0                ; cleaned CCs awaiting their last completion
g_rand      dq 0
g_qpf       dq 0

.data?
align 16
g_entries   OVERLAPPED_ENTRY BATCH dup(<>)
g_nentries  dd ?
g_wsadata   db 408 dup(?)

.code

; bus_init() -> eax 0 ok / 1 failed. Clobbers volatiles.
bus_init proc frame
    ENTRY 16
    xcall mem_init
    mov ecx, 0202h
    lea rdx, g_wsadata
    xcall WSAStartup
    test eax, eax
    jnz fail
    mov rcx, INVALID_HANDLE
    xor edx, edx
    xor r8d, r8d
    mov r9d, 1
    xcall CreateIoCompletionPort
    test rax, rax
    jz fail
    mov g_iocp, rax
    lea rcx, g_rand
    mov edx, 8
    xcall cr_random
    ; xorshift must never hold an all-zero state
    or g_rand, 1
    lea rcx, g_qpf
    xcall QueryPerformanceFrequency
    xcall clock_update
    xor eax, eax
    EXIT
fail:
    mov eax, 1
    EXIT
bus_init endp

; clock_update() - refreshes g_now (ms). Clobbers volatiles.
clock_update proc frame
    ENTRY 0
    xcall GetTickCount64
    mov g_now, rax
    EXIT
clock_update endp

; bus_now() -> rax ms (loop clock). Leaf.
bus_now proc
    mov rax, g_now
    ret
bus_now endp

; bus_qpc() -> rax performance counter ticks. Clobbers volatiles.
bus_qpc proc frame
    ENTRY 16
    lea rcx, [rsp+LOC]
    xcall QueryPerformanceCounter
    mov rax, [rsp+LOC]
    EXIT
bus_qpc endp

; bus_qpf() -> rax ticks per second. Leaf.
bus_qpf proc
    mov rax, g_qpf
    ret
bus_qpf endp

; rand_u64() -> rax pseudo-random (xorshift64*; jitter and shuffles only, never keys).
; Leaf; clobbers rax, rcx.
rand_u64 proc
    mov rax, g_rand
    mov rcx, rax
    shr rcx, 12
    xor rax, rcx
    mov rcx, rax
    shl rcx, 25
    xor rax, rcx
    mov rcx, rax
    shr rcx, 27
    xor rax, rcx
    mov g_rand, rax
    mov rcx, 2545F4914F6CDD1Dh
    imul rax, rcx
    ret
rand_u64 endp

; bus_timer_start(rcx timer, edx delay_ms, r8 cb, r9 arg). A delay of 0 is treated as 1 so a
; timer re-armed from its own callback cannot fire twice in one turn. Leaf; clobbers rax, rdx.
bus_timer_start proc
    mov [rcx].BUS_TIMER.cb, r8
    mov [rcx].BUS_TIMER.arg, r9
    mov eax, edx
    test eax, eax
    jnz @F
    inc eax
@@: add rax, g_now
    mov [rcx].BUS_TIMER.due, rax
    cmp [rcx].BUS_TIMER.armed, 0
    jne done
    mov [rcx].BUS_TIMER.armed, 1
    mov [rcx].BUS_TIMER.tprev, 0
    mov rax, g_timers
    mov [rcx].BUS_TIMER.tnext, rax
    test rax, rax
    jz @F
    mov [rax].BUS_TIMER.tprev, rcx
@@: mov g_timers, rcx
done:
    ret
bus_timer_start endp

; bus_timer_stop(rcx timer). Leaf; clobbers rax, rdx.
bus_timer_stop proc
    cmp [rcx].BUS_TIMER.armed, 0
    je done
    mov [rcx].BUS_TIMER.armed, 0
    mov rax, [rcx].BUS_TIMER.tprev
    mov rdx, [rcx].BUS_TIMER.tnext
    test rax, rax
    jz head
    mov [rax].BUS_TIMER.tnext, rdx
    jmp @F
head:
    mov g_timers, rdx
@@: test rdx, rdx
    jz done
    mov [rdx].BUS_TIMER.tprev, rax
done:
    ret
bus_timer_stop endp

; timers_run() - fires due timers. A callback may arm or stop any timer, so the scan
; restarts after each one. Clobbers volatiles.
timers_run proc private frame
    ENTRY 0, rbx
again:
    mov rbx, g_timers
scan:
    test rbx, rbx
    jz done
    mov rax, [rbx].BUS_TIMER.due
    cmp rax, g_now
    jbe fire
    mov rbx, [rbx].BUS_TIMER.tnext
    jmp scan
fire:
    mov rcx, rbx
    call bus_timer_stop
    mov rcx, [rbx].BUS_TIMER.arg
    xcall qword ptr [rbx].BUS_TIMER.cb
    jmp again
done:
    EXIT
timers_run endp

; timers_wait() -> eax ms until the earliest timer, INFINITE if none. Leaf; clobbers rax, rcx, rdx.
timers_wait proc private
    mov rcx, g_timers
    test rcx, rcx
    jz none
    mov rax, -1
@@: mov rdx, [rcx].BUS_TIMER.due
    cmp rdx, rax
    cmovb rax, rdx
    mov rcx, [rcx].BUS_TIMER.tnext
    test rcx, rcx
    jnz @B
    sub rax, g_now
    jae @F
    xor eax, eax
@@: mov ecx, 7FFFFFFFh
    cmp rax, rcx
    cmova rax, rcx
    ret
none:
    mov eax, INFINITE
    ret
timers_wait endp

; mark_dirty(rcx cc) - schedules a flush at the end of this turn. Leaf; clobbers rax.
mark_dirty proc
    test [rcx].CC.flags, F_DIRTY
    jnz @F
    or [rcx].CC.flags, F_DIRTY
    mov rax, g_dirty
    mov [rcx].CC.dnext, rax
    mov g_dirty, rcx
@@: ret
mark_dirty endp

; settle() - logical cleanup of closed connections and flushing of dirty ones until both
; lists are empty; cleanup runs callbacks that may queue output and a failed flush closes.
; Clobbers volatiles.
settle proc private frame
    ENTRY 0, rbx
again:
    mov rbx, g_cleanup
    test rbx, rbx
    jz flush
    mov rax, [rbx].CC.cnext
    mov g_cleanup, rax
    mov rcx, rbx
    xcall cc_cleanup
    jmp again
flush:
    mov rbx, g_dirty
    test rbx, rbx
    jz check
    mov rax, [rbx].CC.dnext
    mov g_dirty, rax
    and [rbx].CC.flags, not F_DIRTY
    mov rcx, rbx
    xcall cc_flush
    jmp flush
check:
    cmp g_cleanup, 0
    jne again
    cmp g_dirty, 0
    jne again
    EXIT
settle endp

; bus_poll(ecx max_wait_ms) - one loop turn (see client.inc). Clobbers volatiles.
bus_poll proc frame
    ENTRY 0, rbx, rsi, rdi
    mov edi, ecx
    xcall clock_update
    xcall timers_run
    xcall deferred_run
    xcall settle
    xcall cc_reap
    call timers_wait
    cmp eax, edi
    cmova eax, edi
    xor ecx, ecx
    cmp g_deferred, 0
    cmovne eax, ecx
    mov rcx, g_iocp
    lea rdx, g_entries
    mov r8d, BATCH
    lea r9, g_nentries
    mov [rsp+ARG5], rax
    mov qword ptr [rsp+ARG6], 0
    xcall GetQueuedCompletionStatusEx
    test eax, eax
    jz done
    xcall clock_update
    lea rbx, g_entries
    mov esi, g_nentries
dispatch:
    test esi, esi
    jz settled
    mov rcx, [rbx].OVERLAPPED_ENTRY.ovl
    mov edx, [rbx].OVERLAPPED_ENTRY.nbytes
    mov r8, [rcx].COP.ov.Internal
    mov eax, [rcx].COP.kind
    mov rcx, [rcx].COP.conn
    cmp eax, K_RECV
    je recv
    cmp eax, K_SEND
    je send
    xcall cc_connect_done
    jmp next
recv:
    xcall cc_recv_done
    jmp next
send:
    xcall cc_send_done
next:
    add rbx, sizeof OVERLAPPED_ENTRY
    dec esi
    jmp dispatch
settled:
    xcall settle
done:
    EXIT
bus_poll endp

; bus_run(rcx dword* flag) - polls until [flag] != 0. Clobbers volatiles.
bus_run proc frame
    ENTRY 0, rbx
    mov rbx, rcx
@@: cmp dword ptr [rbx], 0
    jne done
    mov ecx, INFINITE
    xcall bus_poll
    jmp @B
done:
    EXIT
bus_run endp

end
