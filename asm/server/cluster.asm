; Cluster membership (SPEC 4.7), mirroring cluster.js: configuration, the known/links
; tables, dialing and retries, PEER/LOAD handling, duplicate-link resolution and the
; cluster timers. Dialing lives in dial.asm, what gets sent in announce.asm, load ticks in
; rebalance.asm.
;
; known: KNOWN entries (address -> fails/dialing/live link), see server.inc.
; links: KNOWN.link = the registered live link for that address.
include server.inc
include crypto.inc

MAX_FAILS   equ 10
KNOWN_MAX   equ 1024            ; learned addresses beyond this are ignored (PEER lists are untrusted in plain mode)

.data
g_cluster   dd 0
g_rebalance dd 1
g_selflen   dd 0
g_interval  dq 1000
g_capacity  real8 1.0
g_known     dq 0                ; KNOWN list in insertion order
g_known_tail dq 0
g_kcount    dd 0
g_tick_due  dq 0
g_connectex dq 0
; WSAID_CONNECTEX {25a207b9-ddf3-4660-8ee9-76e58c74063e}
c_guid_connectex dd 25a207b9h
            dw 0ddf3h, 4660h
            db 8eh, 0e9h, 76h, 0e5h, 8ch, 74h, 06h, 3eh
c_one       real8 1.0
s_peers     db "BUS_PEERS", 0
s_advertise db "BUS_ADVERTISE", 0
s_interval  db "BUS_INTERVAL", 0
s_rebalance db "BUS_REBALANCE", 0
s_capacity  db "BUS_CAPACITY", 0
s_loopback  db "127.0.0.1:"

.data?
g_self      db 256 dup(?)
g_env       db 4096 dup(?)
g_str       db 256 dup(?)       ; one decoded JSON string

.code

; env_get(rcx name) -> rax length of the value in g_env (0 if unset or too long).
; Clobbers volatiles.
env_get proc frame
    ENTRY 0
    lea rdx, g_env
    mov r8d, sizeof g_env
    xcall GetEnvironmentVariableA
    cmp eax, sizeof g_env
    jb @F
    xor eax, eax
@@: EXIT
env_get endp

; ---------------------------------------------------------------------------------------
; known / links

; known_find(rcx addr, rdx len) -> rax KNOWN* (gone ones included) or 0. Clobbers volatiles.
known_find proc frame
    ENTRY 0, rbx, rsi, rdi
    mov rsi, rcx
    mov edi, edx
    mov rbx, g_known
next:
    test rbx, rbx
    jz done
    cmp [rbx].KNOWN.alen, edi
    jne skip
    lea rcx, [rbx].KNOWN.address
    mov rdx, rsi
    mov r8d, edi
    call mem_cmp
    test eax, eax
    jz done
skip:
    mov rbx, [rbx].KNOWN.next
    jmp next
done:
    mov rax, rbx
    EXIT
known_find endp

; known_add(rcx addr, rdx len<=255, r8d force) -> rax new KNOWN*, or 0 when the table
; holds KNOWN_MAX entries and force is 0 (a live link registering always gets an entry).
; Clobbers volatiles.
known_add proc frame
    ENTRY 0, rbx, rsi, rdi
    mov rsi, rcx
    mov edi, edx
    test r8d, r8d
    jnz @F
    xor eax, eax
    cmp g_kcount, KNOWN_MAX
    jae done
@@: mov ecx, sizeof KNOWN
    xcall mem_zalloc
    mov rbx, rax
    inc g_kcount
    mov [rbx].KNOWN.alen, edi
    lea rcx, [rbx].KNOWN.address
    mov rdx, rsi
    mov r8d, edi
    call mem_copy
    mov rax, g_known_tail
    test rax, rax
    jz first
    mov [rax].KNOWN.next, rbx
    jmp @F
first:
    mov g_known, rbx
@@: mov g_known_tail, rbx
    mov rax, rbx
done:
    EXIT
known_add endp

; known_gc(rcx known or 0) - frees a forgotten entry nothing refers to any more.
; Clobbers volatiles.
known_gc proc frame
    ENTRY 0
    test rcx, rcx
    jz done
    cmp [rcx].KNOWN.gone, 0
    je done
    cmp [rcx].KNOWN.seed, 0
    jne done
    cmp [rcx].KNOWN.refs, 0
    jne done
    cmp [rcx].KNOWN.dialing, 0
    jne done
    cmp [rcx].KNOWN.link, 0
    jne done
    ; unlink: rdx = link field pointing at the entry, r8 = previous entry
    lea rdx, g_known
    xor r8d, r8d
@@: mov rax, [rdx]
    test rax, rax
    jz done
    cmp rax, rcx
    je found
    mov r8, rax
    lea rdx, [rax].KNOWN.next
    jmp @B
found:
    mov rax, [rcx].KNOWN.next
    mov [rdx], rax
    cmp g_known_tail, rcx
    jne @F
    mov g_known_tail, r8
@@: dec g_kcount
    xcall mem_free
done:
    EXIT
known_gc endp

; known_peer_set(rcx conn, rdx known or 0) - sets conn.peer, keeping both refcounts right
; (the old entry may become free). Clobbers volatiles.
known_peer_set proc frame
    ENTRY 0
    mov rax, [rcx].CONN.peer
    mov [rcx].CONN.peer, rdx
    test rdx, rdx
    jz @F
    inc [rdx].KNOWN.refs
@@: test rax, rax
    jz done
    dec [rax].KNOWN.refs
    mov rcx, rax
    call known_gc
done:
    EXIT
known_peer_set endp

; is_self(rcx addr, rdx len) -> eax 1 if it is our advertise address. Clobbers volatiles.
is_self proc frame
    ENTRY 0
    cmp edx, g_selflen
    jne no
    mov r8d, edx
    lea rdx, g_self
    call mem_cmp
    xor eax, 1
    EXIT
no:
    xor eax, eax
    EXIT
is_self endp

; learn(rcx addr, rdx len) - a new broker address: remember and dial it (unless it is us
; or already known). Clobbers volatiles.
learn proc frame
    ENTRY 0, rbx, rsi, rdi
    mov rsi, rcx
    mov rdi, rdx
    test rdx, rdx
    jz done
    cmp rdx, 255
    ja done
    call is_self
    test eax, eax
    jnz done
    mov rcx, rsi
    mov rdx, rdi
    call known_find
    test rax, rax
    jz fresh
    cmp [rax].KNOWN.gone, 0
    je done
    mov [rax].KNOWN.gone, 0
    mov [rax].KNOWN.fails, 0
    mov rbx, rax
    jmp go
fresh:
    mov rcx, rsi
    mov rdx, rdi
    xor r8d, r8d
    call known_add
    test rax, rax
    jz done
    mov rbx, rax
go:
    mov rcx, rbx
    call dial
done:
    EXIT
learn endp

; retry(rcx known) - schedules another dial after the interval; forgets a non-seed
; after MAX_FAILS failures. Leaf; clobbers rax.
retry proc
    cmp [rcx].KNOWN.gone, 0
    jne done
    inc [rcx].KNOWN.fails
    cmp [rcx].KNOWN.fails, MAX_FAILS
    jbe again
    cmp [rcx].KNOWN.seed, 0
    jne again
    mov [rcx].KNOWN.gone, 1
    mov [rcx].KNOWN.retry_due, 0
    ret
again:
    mov rax, g_now
    add rax, g_interval
    mov [rcx].KNOWN.retry_due, rax
done:
    ret
retry endp

; link_ready(rcx conn) - a dialed link's transport is ready: introduce ourselves.
; Clobbers volatiles.
link_ready proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    xcall conn_ready
    mov rcx, rbx
    call send_peer
    EXIT
link_ready endp

; ---------------------------------------------------------------------------------------
; PEER / LOAD and link lifetime

; cluster_frame(rcx conn, rdx frame, r8 len) - PEER or LOAD. Clobbers volatiles.
; rbx = conn, rsi = frame, rdi = length
cluster_frame proc frame
    ENTRY 0, rbx, rsi, rdi
    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8
    movzx eax, byte ptr [rsi+4]
    and eax, not REROUTED
    test [rbx].CONN.flags, F_LINK
    jnz link
    ; without encryption a link can't be told from a client until its PEER; with it, only
    ; a socket authenticated as `@broker` is one
    cmp g_noise, 0
    jne close
    cmp eax, T_PEER
    jne close
    or [rbx].CONN.flags, F_LINK
    mov rcx, rbx
    call conn_uncount
    mov eax, T_PEER
link:
    cmp eax, T_LOAD
    je load
    cmp [rbx].CONN.dialed, 0
    jne @F
    mov rcx, rbx
    call send_peer
@@: mov rcx, rbx
    mov rdx, rsi
    mov r8, rdi
    call register
    EXIT
load:
    ; body [load, capacity]: load = number or 0, capacity = number if > 0 else 1
    movzx eax, byte ptr [rsi+9]
    lea rcx, [rsi+rax+HEAD]
    lea rdi, [rsi+rdi]
@@: cmp rcx, rdi
    jae no_nums
    cmp byte ptr [rcx], '['
    je @F
    inc rcx
    jmp @B
@@: inc rcx
    mov rdx, rdi
    call parse_double
    test rax, rax
    jz no_nums
    movsd [rbx].CONN.load, xmm0
    mov rcx, rax
@@: cmp rcx, rdi
    jae no_cap
    cmp byte ptr [rcx], ','
    je @F
    inc rcx
    jmp @B
@@: inc rcx
    mov rdx, rdi
    call parse_double
    test rax, rax
    jz no_cap
    xorpd xmm1, xmm1
    comisd xmm0, xmm1
    jbe no_cap
    movsd [rbx].CONN.capacity, xmm0
    jmp loaded
no_nums:
    mov [rbx].CONN.load, 0
no_cap:
    movsd xmm0, c_one
    movsd [rbx].CONN.capacity, xmm0
loaded:
    or [rbx].CONN.flags, F_HASLOAD
    EXIT
close:
    mov rcx, rbx
    xcall conn_close
    EXIT
cluster_frame endp

; register(rcx conn, rdx frame, r8 len) - PEER(addr, list) on a link: resolve duplicates,
; keep the link, send our interest, learn its peers, re-advertise. Clobbers volatiles.
; rbx = conn, rsi = frame, rdi = frame end, r12 = known, r13 = current link for addr
register proc frame
    ENTRY 0, rbx, rsi, rdi, r12, r13, r14
    mov rbx, rcx
    mov rsi, rdx
    lea rdi, [rdx+r8]
    lea rcx, [rsi+HEAD]
    movzx edx, byte ptr [rsi+9]
    call is_self
    test eax, eax
    jnz close_self
    lea rcx, [rsi+HEAD]
    movzx edx, byte ptr [rsi+9]
    call known_find
    mov r12, rax
    xor r13d, r13d
    test rax, rax
    jz keep
    mov r13, [rax].KNOWN.link
    test r13, r13
    jz keep
    cmp r13, rbx
    je keep
    ; both sides dialed at once: keep the link dialed by the smaller address, so both ends
    ; agree. A link "belongs" to the winner when the winner is the side that dialed it.
    lea rcx, g_self
    lea rdx, [rsi+HEAD]
    movzx r8d, byte ptr [rsi+9]
    call addr_less              ; eax = 1 if self < addr
    mov r14d, eax
    xor ecx, ecx
    cmp [r13].CONN.dialed, 0
    setne cl
    cmp ecx, r14d
    sete cl                     ; cl = current link is the winner's
    xor edx, edx
    cmp [rbx].CONN.dialed, 0
    setne dl
    cmp edx, r14d
    sete dl                     ; dl = this link is the winner's
    mov rax, r13
    test cl, cl
    jz @F
    test dl, dl
    jnz @F
    mov rax, rbx
@@: or [rax].CONN.flags, F_DUP
    mov r14, rax
    mov rcx, rax
    xor edx, edx
    call known_peer_set
    mov rcx, r14
    xcall conn_close
    cmp r14, rbx
    je done
keep:
    test r12, r12
    jnz @F
    lea rcx, [rsi+HEAD]
    movzx edx, byte ptr [rsi+9]
    mov r8d, 1
    call known_add
    mov r12, rax
@@: mov [r12].KNOWN.gone, 0
    mov [r12].KNOWN.fails, 0
    mov [r12].KNOWN.dialing, 0
    mov [r12].KNOWN.retry_due, 0
    mov [r12].KNOWN.link, rbx
    mov rcx, rbx
    mov rdx, r12
    call known_peer_set
    mov rcx, rbx
    xcall topics_send_local
    ; learn every address in the list (r13 = cursor)
    movzx eax, byte ptr [rsi+9]
    lea r13, [rsi+rax+HEAD]
learn_next:
    mov rcx, r13
    mov rdx, rdi
    lea r8, g_str
    call json_next_str
    test rax, rax
    jz learned
    mov r13, rax
    test r8, r8
    js learn_next
    lea rcx, g_str
    mov rdx, r8
    call learn
    jmp learn_next
learned:
    call changed
    jmp done
close_self:
    mov rcx, rbx
    xcall conn_close
done:
    EXIT
register endp

; addr_less(rcx a (len g_selflen), rdx b, r8 blen) -> eax 1 if a < b as byte strings.
; Leaf; clobbers rax, rcx, rdx, r8-r11.
addr_less proc
    mov r9d, g_selflen
    xor r10d, r10d
@@: cmp r10, r9
    jae a_end
    cmp r10, r8
    jae greater
    mov al, [rcx+r10]
    mov r11b, [rdx+r10]
    cmp al, r11b
    jb less
    ja greater
    inc r10
    jmp @B
a_end:
    cmp r10, r8
    jb less
greater:
    xor eax, eax
    ret
less:
    mov eax, 1
    ret
addr_less endp

; cluster_closed(rcx conn) - a link closed (from conn_cleanup). Clobbers volatiles.
; rbx = conn, rsi = registered known
cluster_closed proc frame
    ENTRY 0, rbx, rsi
    mov rbx, rcx
    mov rcx, [rbx].CONN.dialed
    test rcx, rcx
    jz registered
    mov [rcx].KNOWN.dialing, 0
    cmp [rbx].CONN.peer, 0
    jne registered
    test [rbx].CONN.flags, F_DUP
    jnz registered
    call retry
registered:
    mov rsi, [rbx].CONN.peer
    test rsi, rsi
    jz release
    cmp [rsi].KNOWN.link, rbx
    jne release
    mov [rsi].KNOWN.link, 0
    call changed
    mov rcx, rsi
    call retry
release:
    ; drop this conn's references; a forgotten entry may be freed now
    mov rcx, rbx
    xor edx, edx
    call known_peer_set
    mov rcx, [rbx].CONN.dialed
    test rcx, rcx
    jz done
    mov [rbx].CONN.dialed, 0
    dec [rcx].KNOWN.refs
    call known_gc
done:
    EXIT
cluster_closed endp

; ---------------------------------------------------------------------------------------
; Configuration, start and timers

; cluster_config(ecx port) - reads BUS_PEERS / BUS_ADVERTISE / BUS_INTERVAL /
; BUS_REBALANCE / BUS_CAPACITY. Cluster mode is on when peers or advertise is set.
; Clobbers volatiles.
; ebx = port, rsi = cursor, rdi = end, r12 = item start
cluster_config proc frame
    ENTRY 0, rbx, rsi, rdi, r12
    mov ebx, ecx
    lea rcx, s_peers
    call env_get
    test rax, rax
    jz advertise
    mov g_cluster, 1
    ; seeds are known but `gone` until cluster_start learns (and dials) them
    lea rsi, g_env
    lea rdi, [rsi+rax]
item:
    cmp rsi, rdi
    jae advertise
    cmp byte ptr [rsi], ' '
    je @F
    cmp byte ptr [rsi], ','
    jne start_item
@@: inc rsi
    jmp item
start_item:
    mov r12, rsi
@@: cmp rsi, rdi
    jae end_item
    cmp byte ptr [rsi], ','
    je end_item
    cmp byte ptr [rsi], ' '
    je end_item
    inc rsi
    jmp @B
end_item:
    mov rdx, rsi
    sub rdx, r12
    cmp rdx, 255
    ja item
    mov rcx, r12
    call known_find
    test rax, rax
    jnz @F
    mov rcx, r12
    mov rdx, rsi
    sub rdx, r12
    mov r8d, 1
    call known_add
@@: mov [rax].KNOWN.seed, 1
    mov [rax].KNOWN.gone, 1
    jmp item
advertise:
    lea rcx, s_advertise
    call env_get
    test rax, rax
    jz default_self
    cmp rax, 255
    ja default_self
    mov g_cluster, 1
    mov g_selflen, eax
    lea rcx, g_self
    lea rdx, g_env
    mov r8, rax
    call mem_copy
    jmp options
default_self:
    lea rcx, g_self
    lea rdx, s_loopback
    mov r8d, sizeof s_loopback
    call mem_copy
    lea rcx, g_self + sizeof s_loopback
    mov edx, ebx
    call fmt_u64
    add eax, sizeof s_loopback
    mov g_selflen, eax
options:
    cmp g_cluster, 0
    je done
    lea rcx, s_interval
    call env_get
    test rax, rax
    jz @F
    lea rcx, g_env
    mov rdx, rax
    call parse_u32
    test rax, rax
    jle @F
    mov g_interval, rax
@@: lea rcx, s_rebalance
    call env_get
    cmp rax, 1
    jne @F
    cmp byte ptr g_env, '0'
    jne @F
    mov g_rebalance, 0
@@: lea rcx, s_capacity
    call env_get
    test rax, rax
    jz done
    lea rcx, g_env
    lea rdx, [rcx+rax]
    call parse_double
    test rax, rax
    jz done
    xorpd xmm1, xmm1
    comisd xmm0, xmm1
    jbe done
    movsd g_capacity, xmm0
done:
    EXIT
cluster_config endp

; cluster_start() - after listening: load ConnectEx, arm the tick, learn the seeds.
; Clobbers volatiles.
cluster_start proc frame
    ENTRY 16, rbx
    cmp g_cluster, 0
    je done
    xcall new_socket
    mov rbx, rax
    mov rcx, rax
    mov edx, SIO_GET_EXTENSION_FUNCTION_POINTER
    lea r8, c_guid_connectex
    mov r9d, 16
    lea rax, g_connectex
    mov [rsp+ARG5], rax
    mov qword ptr [rsp+ARG6], 8
    lea rax, [rsp+LOC]
    mov [rsp+ARG7], rax
    mov qword ptr [rsp+ARG8], 0
    mov qword ptr [rsp+ARG9], 0
    xcall WSAIoctl
    mov rcx, rbx
    xcall closesocket
    lea rcx, g_rng
    mov edx, 8
    xcall cr_random
    or g_rng, 1                 ; xorshift must not start at 0
    mov rax, g_now
    add rax, g_interval
    mov g_tick_due, rax
    mov rbx, g_known
@@: test rbx, rbx
    jz done
    lea rcx, [rbx].KNOWN.address
    mov edx, [rbx].KNOWN.alen
    call learn
    mov rbx, [rbx].KNOWN.next
    jmp @B
done:
    EXIT
cluster_start endp

; cluster_poll() - due dial retries and the tick. Clobbers volatiles.
cluster_poll proc frame
    ENTRY 0, rbx
    cmp g_cluster, 0
    je done
    mov rbx, g_known
next:
    test rbx, rbx
    jz tick_
    mov rax, [rbx].KNOWN.retry_due
    test rax, rax
    jz @F
    cmp rax, g_now
    ja @F
    mov [rbx].KNOWN.retry_due, 0
    ; a failed dial may free the entry, so step first
    mov rcx, rbx
    mov rbx, [rbx].KNOWN.next
    call dial
    jmp next
@@: mov rbx, [rbx].KNOWN.next
    jmp next
tick_:
    mov rax, g_now
    cmp rax, g_tick_due
    jb done
    add rax, g_interval
    mov g_tick_due, rax
    call tick
done:
    EXIT
cluster_poll endp

; cluster_next() -> rax earliest cluster due time (ms), or -1 when not clustered.
; Leaf; clobbers rax, rcx, rdx.
cluster_next proc
    mov rax, -1
    cmp g_cluster, 0
    je done
    mov rax, g_tick_due
    mov rcx, g_known
@@: test rcx, rcx
    jz done
    mov rdx, [rcx].KNOWN.retry_due
    test rdx, rdx
    jz skip
    cmp rdx, rax
    cmovb rax, rdx
skip:
    mov rcx, [rcx].KNOWN.next
    jmp @B
done:
    ret
cluster_next endp

end
