; Client API: bus_open/wait/close/on/off/emit/call and accessors (SPEC 5)
include internal.inc

.data
s_disc      db "disconnected"
s_long      db "topic too long"
s_client    db "client", 0

.code

; dup_range(rcx ptr, rdx len) -> rax new zstr copy. Clobbers volatiles.
dup_range proc frame
    ENTRY 0, rbx, rsi, rdi
    mov rsi, rcx
    mov rdi, rdx
    lea rcx, [rdx+1]
    xcall mem_alloc
    mov rbx, rax
    mov rcx, rax
    mov rdx, rsi
    mov r8, rdi
    xcall mem_copy
    mov byte ptr [rbx+rdi], 0
    mov rax, rbx
    EXIT
dup_range endp

; parse_seeds(rcx client, rdx zstr list) - splits "a,b, c" into the seeds array.
; Clobbers volatiles.
; rbx = client, rsi = cursor, rdi = token start
parse_seeds proc private frame
    ENTRY 0, rbx, rsi, rdi, r12
    mov rbx, rcx
    mov rsi, rdx
    mov ecx, MAX_ADV * 8
    xcall mem_zalloc
    mov [rbx].CLIENT.seeds, rax
    test rsi, rsi
    jz done
token:
    mov al, [rsi]
    test al, al
    jz done
    cmp al, ','
    je skip
    cmp al, ' '
    je skip
    mov rdi, rsi
@@: mov al, [rsi]
    test al, al
    jz cut
    cmp al, ','
    je cut
    cmp al, ' '
    je cut
    inc rsi
    jmp @B
cut:
    cmp [rbx].CLIENT.nseeds, MAX_ADV
    jae done
    mov rcx, rdi
    mov rdx, rsi
    sub rdx, rdi
    xcall dup_range
    mov ecx, [rbx].CLIENT.nseeds
    mov rdx, [rbx].CLIENT.seeds
    mov [rdx+rcx*8], rax
    inc [rbx].CLIENT.nseeds
    jmp token
skip:
    inc rsi
    jmp token
done:
    EXIT
parse_seeds endp

; bus_open(rcx BUS_OPTS*) -> rax client. See client.inc. Clobbers volatiles.
; rbx = client, rsi = opts
bus_open proc frame
    ENTRY 0, rbx, rsi, rdi
    mov rsi, rcx
    mov ecx, sizeof CLIENT
    xcall mem_zalloc
    mov rbx, rax
    mov eax, [rsi].BUS_OPTS.timeout
    mov ecx, DEF_TIMEOUT
    test eax, eax
    cmovz eax, ecx
    mov [rbx].CLIENT.timeout, eax
    mov eax, [rsi].BUS_OPTS.retry
    mov ecx, DEF_RETRY
    test eax, eax
    cmovz eax, ecx
    mov [rbx].CLIENT.retry, eax
    mov eax, [rsi].BUS_OPTS.maxframe
    mov ecx, MAX_FRAME
    test eax, eax
    cmovz eax, ecx
    mov [rbx].CLIENT.maxframe, eax
    mov rax, [rsi].BUS_OPTS.on_ready
    mov [rbx].CLIENT.on_ready, rax
    mov rax, [rsi].BUS_OPTS.ctx
    mov [rbx].CLIENT.rctx, rax
    mov rdx, [rsi].BUS_OPTS.psk
    test rdx, rdx
    jz plain
    mov [rbx].CLIENT.secure, 1
    lea rcx, [rbx].CLIENT.psk
    mov r8d, 32
    xcall mem_copy
plain:
    mov rdi, [rsi].BUS_OPTS.identity
    test rdi, rdi
    jnz @F
    lea rdi, s_client
@@: mov rcx, rdi
    call str_len
    cmp rax, 255
    ja failed
    mov [rbx].CLIENT.hello, al
    lea ecx, [eax+1]
    mov [rbx].CLIENT.hellolen, ecx
    lea rcx, [rbx].CLIENT.hello+1
    mov rdx, rdi
    mov r8, rax
    xcall mem_copy
    lea rcx, [rbx].CLIENT.pubid
    mov edx, PUB_ID
    xcall cr_random
    mov ecx, HBUCKETS * 8
    xcall mem_zalloc
    mov [rbx].CLIENT.htab, rax
    mov ecx, DBUCKETS * 8
    xcall mem_zalloc
    mov [rbx].CLIENT.dtab, rax
    mov rcx, rbx
    xcall calls_init
    mov rcx, rbx
    mov rdx, [rsi].BUS_OPTS.servers
    xcall parse_seeds
    cmp [rbx].CLIENT.nseeds, 0
    je failed
    mov rcx, rbx
    xcall calls_sweep_cb
    lea rcx, [rbx].CLIENT.dtimer
    mov edx, DEDUP_IDLE
    lea r8, dedup_sweep_cb
    mov r9, rbx
    call bus_timer_start
    mov rcx, rbx
    xcall links_start
    mov rax, rbx
    EXIT
failed:
    mov rcx, rbx
    xcall links_fail
    mov rax, rbx
    EXIT
bus_open endp

; bus_wait(rcx client) -> eax 0 connected / 1 failed. Clobbers volatiles.
bus_wait proc frame
    ENTRY 0, rbx
    mov rbx, rcx
@@: cmp [rbx].CLIENT.state, S_CONNECTING
    jne done
    mov ecx, INFINITE
    xcall bus_poll
    jmp @B
done:
    xor eax, eax
    cmp [rbx].CLIENT.state, S_READY
    setne al
    EXIT
bus_wait endp

; bus_close(rcx client). Clobbers volatiles.
; rbx = client, rsi = cc
bus_close proc frame
    ENTRY 0, rbx, rsi
    mov rbx, rcx
    mov [rbx].CLIENT.closed, 1
    lea rcx, [rbx].CLIENT.sweep
    call bus_timer_stop
    lea rcx, [rbx].CLIENT.rtimer
    call bus_timer_stop
    lea rcx, [rbx].CLIENT.dtimer
    call bus_timer_stop
    mov rsi, [rbx].CLIENT.conns
next:
    test rsi, rsi
    jz done
    mov rcx, rsi
    cmp rsi, [rbx].CLIENT.cur
    je graceful
    xcall cc_close
    jmp @F
graceful:
    xcall cc_end
@@: mov rsi, [rsi].CC.lnext
    jmp next
done:
    mov [rbx].CLIENT.cur, 0
    EXIT
bus_close endp

; bus_on(rcx client, rdx topic, r8 handler, r9 ctx). Clobbers volatiles.
; rbx = client, rsi = topic, rdi = tlen
bus_on proc frame
    ENTRY 0, rbx, rsi, rdi
    mov rbx, rcx
    mov rsi, rdx
    mov [rsp+ARG5], r9
    mov r9, r8
    mov rcx, rdx
    call str_len
    cmp rax, 255
    ja done
    mov rdi, rax
    mov rcx, rbx
    mov rdx, rsi
    mov r8, rdi
    xcall handler_set
    test eax, eax
    jz done
    mov rcx, [rbx].CLIENT.cur
    test rcx, rcx
    jz done
    mov edx, T_SUB
    xor r8d, r8d
    mov r9, rsi
    mov [rsp+ARG5], rdi
    mov qword ptr [rsp+ARG6], 0
    mov qword ptr [rsp+ARG7], 0
    xcall frame_out
done:
    EXIT
bus_on endp

; bus_off(rcx client, rdx topic). Clobbers volatiles.
; rbx = client, rsi = topic, rdi = tlen
bus_off proc frame
    ENTRY 0, rbx, rsi, rdi
    mov rbx, rcx
    mov rsi, rdx
    mov rcx, rdx
    call str_len
    mov rdi, rax
    mov rcx, rbx
    mov rdx, rsi
    mov r8, rdi
    xcall handler_del
    test eax, eax
    jz done
    mov rcx, [rbx].CLIENT.cur
    test rcx, rcx
    jz done
    mov edx, T_UNSUB
    xor r8d, r8d
    mov r9, rsi
    mov [rsp+ARG5], rdi
    mov qword ptr [rsp+ARG6], 0
    mov qword ptr [rsp+ARG7], 0
    xcall frame_out
done:
    EXIT
bus_off endp

; invoke_handler(rcx HENT, rdx client, r8d kind, r9 topic, [5] tlen, [6] body, [7] blen, [8] reply)
; -> eax handler result. Builds the BUS_MSG on this frame so handlers can nest.
; Clobbers volatiles.
invoke_handler proc frame
    ENTRY sizeof BUS_MSG
    lea rax, [rsp+LOC]
    mov [rax].BUS_MSG.client, rdx
    mov [rax].BUS_MSG.kind, r8d
    mov [rax].BUS_MSG.topic, r9
    mov rdx, ARGIN(5)
    mov [rax].BUS_MSG.tlen, edx
    mov rdx, ARGIN(6)
    mov [rax].BUS_MSG.body, rdx
    mov rdx, ARGIN(7)
    mov [rax].BUS_MSG.blen, rdx
    mov rdx, ARGIN(8)
    mov [rax].BUS_MSG.reply, rdx
    mov rdx, rax
    mov rax, [rcx].HENT.cb
    mov rcx, [rcx].HENT.ctx
    xcall rax
    EXIT
invoke_handler endp

; bus_emit(rcx client, rdx topic, r8 body, r9 len). Clobbers volatiles.
; rbx = client, rsi = topic, rdi = body, r12 = len, r13 = tlen
bus_emit proc frame
    ENTRY 0, rbx, rsi, rdi, r12, r13
    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8
    mov r12, r9
    mov rcx, rdx
    call str_len
    cmp rax, 255
    ja done
    mov r13, rax
    cmp [rbx].CLIENT.hcount, 0
    je remote
    mov rcx, rbx
    mov rdx, rsi
    mov r8, r13
    xcall handler_find
    test rax, rax
    jz remote
    mov rcx, rax
    mov rdx, rbx
    mov r8d, BUS_PUB
    mov r9, rsi
    mov [rsp+ARG5], r13
    mov [rsp+ARG6], rdi
    mov [rsp+ARG7], r12
    mov qword ptr [rsp+ARG8], 0
    xcall invoke_handler
remote:
    inc [rbx].CLIENT.seq
    mov rcx, [rbx].CLIENT.cur
    test rcx, rcx
    jz done
    mov edx, T_PUB
    mov r8d, [rbx].CLIENT.seq
    mov r9, rsi
    mov [rsp+ARG5], r13
    lea rax, [r12+PUB_ID]
    mov [rsp+ARG6], rax
    xcall frame_begin
    mov rcx, [rbx].CLIENT.pubid
    mov [rax], rcx
    lea rcx, [rax+PUB_ID]
    mov rdx, rdi
    mov r8, r12
    xcall mem_copy
done:
    EXIT
bus_emit endp

; bus_call(rcx client, rdx topic, r8 body, r9 len, [5] cb, [6] ctx). Clobbers volatiles.
; rbx = client, rsi = topic, rdi = body, r12 = len, r13 = tlen, r14 = cb, r15 = ctx
bus_call proc frame
    ENTRY sizeof BUF, rbx, rsi, rdi, r12, r13, r14, r15
    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8
    mov r12, r9
    mov r14, ARGIN(5)
    mov r15, ARGIN(6)
    mov rcx, rdx
    call str_len
    mov r13, rax
    cmp rax, 255
    ja toolong
    cmp [rbx].CLIENT.hcount, 0
    je remote
    mov rcx, rbx
    mov rdx, rsi
    mov r8, r13
    xcall handler_find
    test rax, rax
    jz remote
    ; local handler: its reply buffer becomes the deferred result as is
    xor ecx, ecx
    mov [rsp+LOC].BUF.data, rcx
    mov [rsp+LOC].BUF.len, rcx
    mov [rsp+LOC].BUF.cap, rcx
    mov rcx, rax
    mov rdx, rbx
    mov r8d, BUS_REQ
    mov r9, rsi
    mov [rsp+ARG5], r13
    mov [rsp+ARG6], rdi
    mov [rsp+ARG7], r12
    lea rax, [rsp+LOC]
    mov [rsp+ARG8], rax
    xcall invoke_handler
    xor r8d, r8d
    test eax, eax
    setnz r8b
    mov rcx, r14
    mov rdx, r15
    mov r9, [rsp+LOC].BUF.data
    mov rax, [rsp+LOC].BUF.len
    mov [rsp+ARG5], rax
    mov qword ptr [rsp+ARG6], 1
    xcall calls_defer
    EXIT
toolong:
    lea r9, s_long
    mov eax, sizeof s_long
    jmp fail
remote:
    mov rax, [rbx].CLIENT.cur
    test rax, rax
    jnz send
    lea r9, s_disc
    mov eax, sizeof s_disc
fail:
    mov rcx, r14
    mov rdx, r15
    mov r8d, BUS_ERROR
    mov [rsp+ARG5], rax
    mov qword ptr [rsp+ARG6], 0
    xcall calls_defer
    EXIT
send:
    mov rcx, rbx
    mov rdx, rax
    mov r8, r14
    mov r9, r15
    xcall calls_add
    mov rcx, [rbx].CLIENT.cur
    mov edx, T_REQ
    mov r8d, eax
    mov r9, rsi
    mov [rsp+ARG5], r13
    mov [rsp+ARG6], rdi
    mov [rsp+ARG7], r12
    xcall frame_out
    EXIT
bus_call endp

; bus_broker(rcx client) -> rax zstr or 0. Leaf.
bus_broker proc
    mov rax, [rcx].CLIENT.cur
    test rax, rax
    jz @F
    mov rax, [rax].CC.raddr
@@: ret
bus_broker endp

; bus_stats(rcx client, rdx qword[4]). Leaf; clobbers rax.
bus_stats proc
    mov rax, [rcx].CLIENT.nmoves
    mov [rdx], rax
    mov rax, [rcx].CLIENT.nreconn
    mov [rdx+8], rax
    mov rax, [rcx].CLIENT.nredir
    mov [rdx+16], rax
    mov rax, [rcx].CLIENT.ndups
    mov [rdx+24], rax
    ret
bus_stats endp

end
