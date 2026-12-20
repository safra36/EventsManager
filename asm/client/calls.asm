; Outgoing RPC calls awaiting RES/ERR: rid hash + deadline-ordered list per client, plus the
; process-wide deferred list for completions that must not run inside bus_call.
include internal.inc

CBUCKETS    equ 4096

.data
g_deferred  dq 0
g_deftail   dq 0
g_freecalls dq 0
s_timeout   db "timeout"
s_disc      db "disconnected"

.code

; call_alloc() -> rax CALL_ (fields undefined). Recycled through a free list: a call is
; created and destroyed per request. Clobbers volatiles.
call_alloc proc private frame
    ENTRY 0
    mov rax, g_freecalls
    test rax, rax
    jz fresh
    mov rcx, [rax].CALL_.next
    mov g_freecalls, rcx
    EXIT
fresh:
    mov ecx, sizeof CALL_
    xcall mem_alloc
    EXIT
call_alloc endp

; call_free(rcx call). Leaf; clobbers rax.
call_free proc private
    mov rax, g_freecalls
    mov [rcx].CALL_.next, rax
    mov g_freecalls, rcx
    ret
call_free endp

; calls_init(rcx client) - allocates the rid hash. Clobbers volatiles.
calls_init proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    mov ecx, CBUCKETS * 8
    xcall mem_zalloc
    mov [rbx].CLIENT.ctab, rax
    mov [rbx].CLIENT.cmask, CBUCKETS - 1
    EXIT
calls_init endp

; calls_grow(rcx client) - doubles the buckets and rehashes from the list. Clobbers volatiles.
; rbx = client, rsi = call, rdi = new table, r12d = new mask
calls_grow proc private frame
    ENTRY 0, rbx, rsi, rdi, r12
    mov rbx, rcx
    mov r12d, [rbx].CLIENT.cmask
    lea r12d, [r12d*2+1]
    lea ecx, [r12d+1]
    shl rcx, 3
    xcall mem_zalloc
    mov rdi, rax
    mov rcx, [rbx].CLIENT.ctab
    xcall mem_free
    mov [rbx].CLIENT.ctab, rdi
    mov [rbx].CLIENT.cmask, r12d
    mov rsi, [rbx].CLIENT.chead
@@: test rsi, rsi
    jz done
    mov eax, [rsi].CALL_.rid
    and eax, r12d
    mov rcx, [rdi+rax*8]
    mov [rsi].CALL_.hnext, rcx
    mov [rdi+rax*8], rsi
    mov rsi, [rsi].CALL_.next
    jmp @B
done:
    EXIT
calls_grow endp

; calls_add(rcx client, rdx cc, r8 cb, r9 ctx) -> eax rid. Registers a call sent on cc.
; Clobbers volatiles.
; rbx = client, rsi = call
calls_add proc frame
    ENTRY 0, rbx, rsi, rdi, r12, r13
    mov rbx, rcx
    mov rdi, rdx
    mov r12, r8
    mov r13, r9
    mov eax, [rbx].CLIENT.ccount
    mov ecx, [rbx].CLIENT.cmask
    cmp eax, ecx
    jbe @F
    mov rcx, rbx
    xcall calls_grow
@@: xcall call_alloc
    mov rsi, rax
    mov [rsi].CALL_.conn, rdi
    mov [rsi].CALL_.cb, r12
    mov [rsi].CALL_.ctx, r13
    mov eax, [rbx].CLIENT.timeout
    add rax, g_now
    mov [rsi].CALL_.deadline, rax
    inc [rbx].CLIENT.nextrid
    mov eax, [rbx].CLIENT.nextrid
    mov [rsi].CALL_.rid, eax
    and eax, [rbx].CLIENT.cmask
    mov rcx, [rbx].CLIENT.ctab
    mov rdx, [rcx+rax*8]
    mov [rsi].CALL_.hnext, rdx
    mov [rcx+rax*8], rsi
    ; deadlines only grow, so appending keeps the list sorted for the sweep
    mov [rsi].CALL_.next, 0
    mov rax, [rbx].CLIENT.ctail
    mov [rsi].CALL_.prev, rax
    test rax, rax
    jz first
    mov [rax].CALL_.next, rsi
    jmp @F
first:
    mov [rbx].CLIENT.chead, rsi
@@: mov [rbx].CLIENT.ctail, rsi
    inc [rbx].CLIENT.ccount
    mov eax, [rsi].CALL_.rid
    EXIT
calls_add endp

; calls_remove(rcx client, rdx call) - unlinks from the hash and the list. Leaf;
; clobbers rax, r8, r9.
calls_remove proc private
    mov eax, [rdx].CALL_.rid
    and eax, [rcx].CLIENT.cmask
    mov r8, [rcx].CLIENT.ctab
    lea r8, [r8+rax*8]
@@: cmp [r8], rdx
    je @F
    mov r8, [r8]
    jmp @B
@@: mov rax, [rdx].CALL_.hnext
    mov [r8], rax
    mov rax, [rdx].CALL_.prev
    mov r8, [rdx].CALL_.next
    test rax, rax
    jz head
    mov [rax].CALL_.next, r8
    jmp @F
head:
    mov [rcx].CLIENT.chead, r8
@@: test r8, r8
    jz tail
    mov [r8].CALL_.prev, rax
    jmp @F
tail:
    mov [rcx].CLIENT.ctail, rax
@@: dec [rcx].CLIENT.ccount
    ret
calls_remove endp

; finish(rcx call, edx status, r8 data, r9 len) - runs the completion and recycles the call.
; Clobbers volatiles.
finish proc private frame
    ENTRY 0, rbx
    mov rbx, rcx
    mov rax, [rbx].CALL_.cb
    mov rcx, [rbx].CALL_.ctx
    xcall rax
    mov rcx, rbx
    call call_free
    EXIT
finish endp

; calls_settle(rcx client, edx rid, r8d type, r9 body, [ARG5] blen) - RES/ERR arrived.
; Unknown rids (already timed out) are ignored. Clobbers volatiles.
calls_settle proc frame
    ENTRY 0, rbx, rsi, rdi
    mov rsi, r8
    mov rdi, r9
    mov eax, edx
    and eax, [rcx].CLIENT.cmask
    mov rbx, [rcx].CLIENT.ctab
    mov rbx, [rbx+rax*8]
@@: test rbx, rbx
    jz done
    cmp [rbx].CALL_.rid, edx
    je found
    mov rbx, [rbx].CALL_.hnext
    jmp @B
found:
    mov rdx, rbx
    call calls_remove
    xor edx, edx
    cmp esi, T_ERR
    sete dl
    mov rcx, rbx
    mov r8, rdi
    mov r9, ARGIN(5)
    xcall finish
done:
    EXIT
calls_settle endp

; calls_fail_conn(rcx client, rdx cc) - fails every call sent on cc with "disconnected".
; Clobbers volatiles.
; rbx = client, rsi = cc, rdi = call, r12 = successor
calls_fail_conn proc frame
    ENTRY 0, rbx, rsi, rdi, r12
    mov rbx, rcx
    mov rsi, rdx
    mov rdi, [rbx].CLIENT.chead
next:
    test rdi, rdi
    jz done
    ; read before the callback: it may append calls, never remove other ones
    mov r12, [rdi].CALL_.next
    cmp [rdi].CALL_.conn, rsi
    jne skip
    mov rcx, rbx
    mov rdx, rdi
    call calls_remove
    mov rcx, rdi
    mov edx, BUS_ERROR
    lea r8, s_disc
    mov r9d, sizeof s_disc
    xcall finish
skip:
    mov rdi, r12
    jmp next
done:
    EXIT
calls_fail_conn endp

; calls_sweep_cb(rcx client) - timer: expired calls fail with "timeout"; re-arms itself
; every max(timeout / 4, 50) ms. Clobbers volatiles.
calls_sweep_cb proc frame
    ENTRY 0, rbx, rsi
    mov rbx, rcx
next:
    mov rsi, [rbx].CLIENT.chead
    test rsi, rsi
    jz rearm
    mov rax, [rsi].CALL_.deadline
    cmp rax, g_now
    ja rearm
    mov rcx, rbx
    mov rdx, rsi
    call calls_remove
    mov rcx, rsi
    mov edx, BUS_ERROR
    lea r8, s_timeout
    mov r9d, sizeof s_timeout
    xcall finish
    jmp next
rearm:
    cmp [rbx].CLIENT.closed, 0
    jne done
    mov edx, [rbx].CLIENT.timeout
    shr edx, 2
    mov eax, 50
    cmp edx, eax
    cmovb edx, eax
    lea rcx, [rbx].CLIENT.sweep
    lea r8, calls_sweep_cb
    mov r9, rbx
    call bus_timer_start
done:
    EXIT
calls_sweep_cb endp

; calls_defer(rcx cb, rdx ctx, r8d status, r9 data, [ARG5] dlen, [ARG6] owned) - queues a
; completion for the next turn. owned = data is heap memory freed after the callback.
; Clobbers volatiles.
calls_defer proc frame
    ENTRY 0, rbx, rsi, rdi, r12
    mov rbx, rcx
    mov rsi, rdx
    mov edi, r8d
    mov r12, r9
    xcall call_alloc
    mov [rax].CALL_.cb, rbx
    mov [rax].CALL_.ctx, rsi
    mov [rax].CALL_.status, edi
    mov [rax].CALL_.data, r12
    mov rcx, ARGIN(5)
    mov [rax].CALL_.dlen, rcx
    mov rcx, ARGIN(6)
    mov [rax].CALL_.owned, ecx
    mov [rax].CALL_.next, 0
    mov rcx, g_deftail
    test rcx, rcx
    jz empty
    mov [rcx].CALL_.next, rax
    jmp @F
empty:
    mov g_deferred, rax
@@: mov g_deftail, rax
    EXIT
calls_defer endp

; deferred_run() - completes the deferred calls queued before this turn; ones queued by
; these callbacks wait for the next turn. Clobbers volatiles.
; rbx = call, rsi = successor
deferred_run proc frame
    ENTRY 0, rbx, rsi
    mov rbx, g_deferred
    mov g_deferred, 0
    mov g_deftail, 0
next:
    test rbx, rbx
    jz done
    mov rsi, [rbx].CALL_.next
    mov rcx, [rbx].CALL_.ctx
    mov edx, [rbx].CALL_.status
    mov r8, [rbx].CALL_.data
    mov r9, [rbx].CALL_.dlen
    xcall qword ptr [rbx].CALL_.cb
    cmp [rbx].CALL_.owned, 0
    je @F
    mov rcx, [rbx].CALL_.data
    xcall mem_free
@@: mov rcx, rbx
    call call_free
    mov rbx, rsi
    jmp next
done:
    EXIT
deferred_run endp

end
