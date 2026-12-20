; Client drain (SPEC 4.6): covered -> linger -> release -> idle -> graceful close,
; with a deadline that closes it at any step. Driven by the conn's timer.
include server.inc

.code

; drain_start(rcx conn) - a client sent DRAIN. Idempotent. Clobbers volatiles.
drain_start proc frame
    ENTRY 0
    test [rcx].CONN.flags, F_DRAINING
    jnz done
    or [rcx].CONN.flags, F_DRAINING
    mov rax, g_now
    add rax, DRAIN_TIMEOUT
    mov [rcx].CONN.deadline, rax
    mov [rcx].CONN.dstate, D_COVER
    xcall drain_tick
done:
    EXIT
drain_start endp

; drain_tick(rcx conn) - advances the drain state machine. Clobbers volatiles.
drain_tick proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    test [rbx].CONN.flags, F_CLOSED or F_ENDING
    jnz stop
    mov eax, [rbx].CONN.dstate
    cmp eax, D_LINGER
    je release
    ja idle
    mov rax, g_now
    cmp rax, [rbx].CONN.deadline
    jae finish
    mov rcx, rbx
    call topics_covered
    mov edx, DRAIN_POLL
    test eax, eax
    jz rearm
    ; the linger lets the new broker's interest reach the other brokers before ours goes
    mov [rbx].CONN.dstate, D_LINGER
    mov edx, DRAIN_LINGER
    jmp rearm
release:
    mov rcx, rbx
    xcall topics_release
    mov [rbx].CONN.dstate, D_IDLE
idle:
    mov rax, g_now
    cmp rax, [rbx].CONN.deadline
    jae finish
    cmp [rbx].CONN.pend, 0
    je finish
    mov edx, DRAIN_POLL
rearm:
    add rdx, g_now
    mov rcx, rbx
    call timer_set
    EXIT
finish:
    mov rcx, rbx
    xcall conn_end
stop:
    mov rcx, rbx
    call timer_clear
    EXIT
drain_tick endp

end
