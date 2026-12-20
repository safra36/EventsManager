; The client's view of the cluster (seeds + advertised brokers) and the connection policy:
; initial connect over shuffled seeds, make-before-break moves, jittered reconnects, and what
; happens when a connection becomes ready or closes (SPEC 5).
include internal.inc

.code

; links_start(rcx client) - shuffles the seed order and starts the initial connect.
; Clobbers volatiles.
; rbx = client, rsi = order array, edi = i
links_start proc frame
    ENTRY 0, rbx, rsi, rdi
    mov rbx, rcx
    mov ecx, [rbx].CLIENT.nseeds
    shl ecx, 2
    xcall mem_alloc
    mov rsi, rax
    mov [rbx].CLIENT.order, rax
    xor edi, edi
@@: cmp edi, [rbx].CLIENT.nseeds
    jae shuffle
    mov [rsi+rdi*4], edi
    inc edi
    jmp @B
shuffle:
    ; Fisher-Yates: swap i with a random j <= i, from the top down
    mov edi, [rbx].CLIENT.nseeds
@@: dec edi
    jle go
    call rand_u64
    lea ecx, [edi+1]
    xor edx, edx
    div rcx
    mov eax, [rsi+rdi*4]
    mov ecx, [rsi+rdx*4]
    mov [rsi+rdi*4], ecx
    mov [rsi+rdx*4], eax
    jmp @B
go:
    mov [rbx].CLIENT.oidx, 0
    mov rcx, rbx
    xcall links_first_next
    EXIT
links_start endp

; links_first_next(rcx client) - initial connect: opens the next untried seed; when none is
; left the client has failed. Clobbers volatiles.
links_first_next proc frame
    ENTRY 0, rbx
    mov rbx, rcx
next:
    mov eax, [rbx].CLIENT.oidx
    cmp eax, [rbx].CLIENT.nseeds
    jae exhausted
    inc [rbx].CLIENT.oidx
    mov rcx, [rbx].CLIENT.order
    mov eax, [rcx+rax*4]
    mov rcx, [rbx].CLIENT.seeds
    mov rdx, [rcx+rax*8]
    mov rcx, rbx
    mov r8d, P_FIRST
    xcall cc_open
    test rax, rax
    jz next
    EXIT
exhausted:
    mov rcx, rbx
    xcall links_fail
    EXIT
links_first_next endp

; links_fail(rcx client) - the initial connect failed: the client is dead; reports it.
; Clobbers volatiles.
links_fail proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    mov [rbx].CLIENT.state, S_FAILED
    mov [rbx].CLIENT.closed, 1
    lea rcx, [rbx].CLIENT.sweep
    call bus_timer_stop
    lea rcx, [rbx].CLIENT.dtimer
    call bus_timer_stop
    lea rcx, [rbx].CLIENT.rtimer
    call bus_timer_stop
    mov rax, [rbx].CLIENT.on_ready
    test rax, rax
    jz done
    mov rcx, [rbx].CLIENT.rctx
    mov rdx, rbx
    mov r8d, 1
    xcall rax
done:
    EXIT
links_fail endp

; links_cluster(rcx client, rdx body, r8 len) - CLUSTER: replaces the advertised list with
; the strings of the JSON array (no escapes in addresses). Clobbers volatiles.
; rbx = client, rsi = cursor, rdi = end, r12 = string start
links_cluster proc frame
    ENTRY 0, rbx, rsi, rdi, r12
    mov rbx, rcx
    mov rsi, rdx
    lea rdi, [rdx+r8]
@@: mov eax, [rbx].CLIENT.nadv
    test eax, eax
    jz scan
    dec eax
    mov [rbx].CLIENT.nadv, eax
    mov rcx, [rbx+rax*8].CLIENT.adv
    xcall mem_free
    jmp @B
scan:
    cmp rsi, rdi
    jae done
    cmp byte ptr [rsi], '"'
    je open
    inc rsi
    jmp scan
open:
    inc rsi
    mov r12, rsi
@@: cmp rsi, rdi
    jae done
    cmp byte ptr [rsi], '"'
    je close
    inc rsi
    jmp @B
close:
    cmp [rbx].CLIENT.nadv, MAX_ADV
    jae done
    mov rcx, r12
    mov rdx, rsi
    sub rdx, r12
    xcall dup_range
    mov ecx, [rbx].CLIENT.nadv
    mov [rbx+rcx*8].CLIENT.adv, rax
    inc [rbx].CLIENT.nadv
    inc rsi
    jmp scan
done:
    EXIT
links_cluster endp

; links_listed(rcx client, rdx addr, r8 len) -> eax 1 if addr is advertised. Clobbers volatiles.
; rbx = client, rsi = addr, rdi = len, r12d = index
links_listed proc frame
    ENTRY 0, rbx, rsi, rdi, r12
    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8
    xor r12d, r12d
next:
    cmp r12d, [rbx].CLIENT.nadv
    jae no
    mov rcx, [rbx+r12*8].CLIENT.adv
    call str_len
    cmp rax, rdi
    jne skip
    mov rcx, [rbx+r12*8].CLIENT.adv
    mov rdx, rsi
    mov r8, rdi
    xcall mem_cmp
    test eax, eax
    jz yes
skip:
    inc r12d
    jmp next
yes:
    mov eax, 1
    EXIT
no:
    xor eax, eax
    EXIT
links_listed endp

; links_move(rcx client, rdx addr, r8 len) - REDIRECT accepted: opens the new connection;
; client_conn_ready completes the move. Clobbers volatiles.
; rbx = client, rsi = zstr copy
links_move proc frame
    ENTRY 0, rbx, rsi
    mov rbx, rcx
    cmp [rbx].CLIENT.moving, 0
    jne done
    mov rcx, rdx
    mov rdx, r8
    xcall dup_range
    mov rsi, rax
    mov rcx, rbx
    mov rdx, rsi
    mov r8d, P_MOVE
    xcall cc_open
    test rax, rax
    jz @F
    mov [rbx].CLIENT.moving, 1
@@: mov rcx, rsi
    xcall mem_free
done:
    EXIT
links_move endp

; str_eq(rcx zstr, rdx zstr) -> eax 1 equal. Leaf; clobbers rax, rcx, rdx.
str_eq proc private
@@: mov al, [rcx]
    cmp al, [rdx]
    jne no
    test al, al
    jz yes
    inc rcx
    inc rdx
    jmp @B
yes:
    mov eax, 1
    ret
no:
    xor eax, eax
    ret
str_eq endp

; links_pick(rcx client, rdx avoid zstr or 0) -> rax zstr: a random broker from advertised +
; seeds, excluding avoid unless it is the only one. Seeds stay in the pool so a fully
; restarted cluster can still be found. Clobbers volatiles.
; rbx = client, rsi = avoid, edi = all count, r12d = ok count, r13 = candidate, r14d = index
; locals: [0..] all (2 * MAX_ADV), [256..] ok (2 * MAX_ADV)
links_pick proc frame
    ENTRY 512, rbx, rsi, rdi, r12, r13, r14
    mov rbx, rcx
    mov rsi, rdx
    xor edi, edi
    xor r14d, r14d
adv:
    cmp r14d, [rbx].CLIENT.nadv
    jae seeds
    mov rax, [rbx+r14*8].CLIENT.adv
    mov [rsp+LOC+rdi*8], rax
    inc edi
    inc r14d
    jmp adv
seeds:
    xor r14d, r14d
seed:
    cmp r14d, [rbx].CLIENT.nseeds
    jae filter
    mov rax, [rbx].CLIENT.seeds
    mov r13, [rax+r14*8]
    inc r14d
    xor r12d, r12d
@@: cmp r12d, [rbx].CLIENT.nadv
    jae add_seed
    mov rcx, [rbx+r12*8].CLIENT.adv
    mov rdx, r13
    call str_eq
    test eax, eax
    jnz seed
    inc r12d
    jmp @B
add_seed:
    mov [rsp+LOC+rdi*8], r13
    inc edi
    jmp seed
filter:
    xor r12d, r12d
    xor r14d, r14d
@@: cmp r14d, edi
    jae choose
    mov r13, [rsp+LOC+r14*8]
    inc r14d
    test rsi, rsi
    jz keep
    mov rcx, r13
    mov rdx, rsi
    call str_eq
    test eax, eax
    jnz @B
keep:
    mov [rsp+LOC+256+r12*8], r13
    inc r12d
    jmp @B
choose:
    lea r13, [rsp+LOC+256]
    test r12d, r12d
    jnz @F
    lea r13, [rsp+LOC]
    mov r12d, edi
@@: call rand_u64
    xor edx, edx
    div r12
    mov rax, [r13+rdx*8]
    EXIT
links_pick endp

; links_reconnect_later(rcx client, rdx dead zstr) - schedules a reconnect after
; retry * (0.5 + random): jitter spreads a dead broker's clients over the survivors.
; Clobbers volatiles.
; rbx = client
links_reconnect_later proc frame
    ENTRY 0, rbx, rsi
    mov rbx, rcx
    mov rcx, rdx
    call str_len
    mov rdx, rax
    xcall dup_range
    mov rsi, rax
    mov rcx, [rbx].CLIENT.dead
    xcall mem_free
    mov [rbx].CLIENT.dead, rsi
    call rand_u64
    mov ecx, [rbx].CLIENT.retry
    xor edx, edx
    div rcx
    mov eax, [rbx].CLIENT.retry
    shr eax, 1
    add edx, eax
    lea rcx, [rbx].CLIENT.rtimer
    lea r8, reconnect_cb
    mov r9, rbx
    call bus_timer_start
    EXIT
links_reconnect_later endp

; reconnect_cb(rcx client) - timer: connects to a random broker unless closed or a move
; already reconnected us. Clobbers volatiles.
reconnect_cb proc private frame
    ENTRY 0, rbx, rsi
    mov rbx, rcx
    cmp [rbx].CLIENT.closed, 0
    jne done
    cmp [rbx].CLIENT.cur, 0
    jne done
    mov rcx, rbx
    mov rdx, [rbx].CLIENT.dead
    xcall links_pick
    mov rsi, rax
    mov rcx, rbx
    mov rdx, rsi
    mov r8d, P_RECONNECT
    xcall cc_open
    test rax, rax
    jnz done
    mov rcx, rbx
    mov rdx, rsi
    xcall links_reconnect_later
done:
    EXIT
reconnect_cb endp

; client_conn_ready(rcx cc) - the transport is ready: resubscribe and make it current
; (make-before-break for a move: DRAIN the old connection after). Clobbers volatiles.
; rbx = cc, rsi = client, rdi = previous current connection
client_conn_ready proc frame
    ENTRY 0, rbx, rsi, rdi
    mov rbx, rcx
    mov rsi, [rcx].CC.owner
    lea rcx, [rbx].CC.dtimer
    call bus_timer_stop
    cmp [rsi].CLIENT.closed, 0
    jne surplus
    cmp [rbx].CC.purpose, P_RECONNECT
    jne @F
    ; a move connected us while this reconnect was in flight
    cmp [rsi].CLIENT.cur, 0
    jne surplus
@@: mov rcx, rsi
    mov rdx, rbx
    xcall handlers_subscribe
    mov rdi, [rsi].CLIENT.cur
    mov [rsi].CLIENT.cur, rbx
    mov eax, [rbx].CC.purpose
    cmp eax, P_MOVE
    je moved
    cmp eax, P_RECONNECT
    je reconnected
    mov [rsi].CLIENT.state, S_READY
    mov rax, [rsi].CLIENT.on_ready
    test rax, rax
    jz done
    mov rcx, [rsi].CLIENT.rctx
    mov rdx, rsi
    xor r8d, r8d
    xcall rax
    jmp done
reconnected:
    inc [rsi].CLIENT.nreconn
    jmp done
moved:
    mov [rsi].CLIENT.moving, 0
    inc [rsi].CLIENT.nmoves
    test rdi, rdi
    jz done
    test [rdi].CC.flags, F_CLOSED
    jnz done
    or [rdi].CC.flags, F_DRAINED
    mov rcx, rdi
    mov edx, T_DRAIN
    xor r8d, r8d
    xor r9d, r9d
    mov qword ptr [rsp+ARG5], 0
    mov qword ptr [rsp+ARG6], 0
    mov qword ptr [rsp+ARG7], 0
    xcall frame_out
    ; the broker closes a drained connection itself; this only covers one that doesn't
    lea rcx, [rdi].CC.dtimer
    mov edx, [rsi].CLIENT.timeout
    add edx, 1000
    lea r8, cc_close
    mov r9, rdi
    call bus_timer_start
    jmp done
surplus:
    mov rcx, rbx
    xcall cc_end
done:
    EXIT
client_conn_ready endp

; client_conn_closed(rcx cc) - called from cleanup: fails the calls sent on it, then
; reconnects (current connection lost), tries the next seed (initial connect), or gives up a
; move. Clobbers volatiles.
; rbx = cc, rsi = client
client_conn_closed proc frame
    ENTRY 0, rbx, rsi
    mov rbx, rcx
    mov rsi, [rcx].CC.owner
    mov rcx, rsi
    mov rdx, rbx
    xcall calls_fail_conn
    cmp [rsi].CLIENT.closed, 0
    jne done
    cmp rbx, [rsi].CLIENT.cur
    jne notcur
    mov [rsi].CLIENT.cur, 0
    jmp reconnect
notcur:
    test [rbx].CC.flags, F_READY
    jnz done
    mov eax, [rbx].CC.purpose
    cmp eax, P_MOVE
    je move
    cmp eax, P_RECONNECT
    je reconnect
    mov rcx, rsi
    xcall links_first_next
    jmp done
move:
    mov [rsi].CLIENT.moving, 0
    jmp done
reconnect:
    mov rcx, rsi
    mov rdx, [rbx].CC.raddr
    xcall links_reconnect_later
done:
    EXIT
client_conn_closed endp

end
