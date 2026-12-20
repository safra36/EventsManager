; emcli roles for numbered pub/sub streams: sub (verify) and pub (produce)
include emcli.inc

MAX_N       equ 1 shl 26        ; largest stream number a subscriber tracks

; Per-subscriber-client tally; counts[n] = deliveries of [n] (saturating)
SUBST struct
    counts      dq ?
    cap         dq ?
    received    dq ?
    unique      dq ?
    dups        dq ?
    maxn        dq ?
    bad         dq ?
SUBST ends

.data
s_expect    db "--expect", 0
s_rate      db "--rate", 0
s_count     db "--count", 0
s_settle    db "--settle", 0
s_delay     db "--delay", 0
s_subres    db '{"role":"sub","clients":', 0
s_received  db ',"received":', 0
s_unique    db ',"unique":', 0
s_missing   db ',"missing":', 0
s_dup       db ',"dup":', 0
s_bad       db ',"bad":', 0
s_each      db ',"expected_each":', 0
s_pubres    db '{"role":"pub","sent":', 0
s_dropped   db ',"dropped":', 0
s_sep       db ",", 0
s_end       db "}", 10, 0

align 8
g_expect    dq 0

.data?
align 8
g_subst     dq MAX_CLIENTS dup(?)
g_check     BUS_TIMER <>

.code

; sub_cb(rcx SUBST*, rdx msg) -> eax 0. Clobbers volatiles.
; rbx = state, rsi = n
sub_cb proc frame
    ENTRY 32, rbx, rsi, rdi
    mov rbx, rcx
    mov rcx, [rdx].BUS_MSG.body
    mov rdx, [rdx].BUS_MSG.blen
    lea r8, [rsp+LOC]
    mov r9d, 4
    call bus_json_ints
    cmp rax, 1
    jl bad
    mov rsi, [rsp+LOC]
    cmp rsi, MAX_N
    jae bad
    inc [rbx].SUBST.received
    cmp rsi, [rbx].SUBST.cap
    jb counted
    ; grow to at least n + 1, doubling, and zero the new part
    mov rdi, [rbx].SUBST.cap
    add rdi, rdi
    lea rax, [rsi+1]
    cmp rdi, rax
    cmovb rdi, rax
    mov eax, 4096
    cmp rdi, rax
    cmovb rdi, rax
    mov rcx, [rbx].SUBST.counts
    mov rdx, rdi
    xcall mem_realloc
    mov [rbx].SUBST.counts, rax
    mov rcx, [rbx].SUBST.cap
    add rax, rcx
@@: cmp rcx, rdi
    jae @F
    mov byte ptr [rax], 0
    inc rax
    inc rcx
    jmp @B
@@: mov [rbx].SUBST.cap, rdi
counted:
    mov rax, [rbx].SUBST.counts
    movzx ecx, byte ptr [rax+rsi]
    test ecx, ecx
    jnz again
    inc [rbx].SUBST.unique
    jmp @F
again:
    inc [rbx].SUBST.dups
@@: cmp ecx, 255
    jae @F
    inc byte ptr [rax+rsi]
@@: cmp rsi, [rbx].SUBST.maxn
    jle done
    mov [rbx].SUBST.maxn, rsi
    jmp done
bad:
    inc [rbx].SUBST.bad
done:
    xor eax, eax
    EXIT
sub_cb endp

; check_cb(rcx 0) - --expect: stops once every client has seen all of 0..N-1. Clobbers volatiles.
check_cb proc frame
    ENTRY 0
    xor ecx, ecx
@@: cmp ecx, g_nclients
    jae complete
    lea rax, g_subst
    mov rax, [rax+rcx*8]
    mov rdx, [rax].SUBST.unique
    cmp rdx, g_expect
    jb rearm
    inc ecx
    jmp @B
complete:
    mov g_stop, 1
    EXIT
rearm:
    lea rcx, g_check
    mov edx, 20
    lea r8, check_cb
    xor r9d, r9d
    call bus_timer_start
    EXIT
check_cb endp

; role_sub() - see emcli.asm. Clobbers volatiles.
; ebx = index, rsi = state; locals: [0] received, [8] unique, [16] missing, [24] dup,
; [32] bad, [40] numbers expected per client
role_sub proc frame
    ENTRY 48, rbx, rsi, rdi
    lea rcx, s_expect
    xor edx, edx
    xcall opt_num
    mov g_expect, rax
    xor ebx, ebx
@@: mov ecx, sizeof SUBST
    xcall mem_zalloc
    mov [rax].SUBST.maxn, -1
    lea rcx, g_subst
    mov [rcx+rbx*8], rax
    mov r9, rax
    lea rcx, g_clients
    mov rcx, [rcx+rbx*8]
    mov rdx, g_topic
    lea r8, sub_cb
    xcall bus_on
    inc ebx
    cmp ebx, g_nclients
    jb @B
    xor ecx, ecx
    xcall bus_poll
    xcall say_ready
    cmp g_expect, 0
    je @F
    xor ecx, ecx
    xcall check_cb
@@: mov rcx, g_duration
    xcall run_for
    ; numbers expected per client: --expect, else everything up to the highest seen anywhere
    mov rax, g_expect
    test rax, rax
    jnz have
    mov rax, -1
    xor ebx, ebx
@@: cmp ebx, g_nclients
    jae @F
    lea rcx, g_subst
    mov rcx, [rcx+rbx*8]
    mov rdx, [rcx].SUBST.maxn
    cmp rdx, rax
    cmovg rax, rdx
    inc ebx
    jmp @B
@@: inc rax
have:
    mov [rsp+LOC+40], rax
    xor eax, eax
    mov [rsp+LOC], rax
    mov [rsp+LOC+8], rax
    mov [rsp+LOC+16], rax
    mov [rsp+LOC+24], rax
    mov [rsp+LOC+32], rax
    xor ebx, ebx
client:
    cmp ebx, g_nclients
    jae report
    lea rcx, g_subst
    mov rsi, [rcx+rbx*8]
    mov rax, [rsi].SUBST.received
    add [rsp+LOC], rax
    mov rax, [rsi].SUBST.unique
    add [rsp+LOC+8], rax
    mov rax, [rsi].SUBST.dups
    add [rsp+LOC+24], rax
    mov rax, [rsi].SUBST.bad
    add [rsp+LOC+32], rax
    ; missing = expected numbers this client never got
    xor edi, edi
missing:
    cmp rdi, [rsp+LOC+40]
    jae nextc
    cmp rdi, [rsi].SUBST.cap
    jae absent
    mov rax, [rsi].SUBST.counts
    cmp byte ptr [rax+rdi], 0
    jne @F
absent:
    inc qword ptr [rsp+LOC+16]
@@: inc rdi
    jmp missing
nextc:
    inc ebx
    jmp client
report:
    lea rcx, s_subres
    xcall out_str
    mov ecx, g_nclients
    xcall out_i64
    lea rcx, s_received
    xcall out_str
    mov rcx, [rsp+LOC]
    xcall out_i64
    lea rcx, s_unique
    xcall out_str
    mov rcx, [rsp+LOC+8]
    xcall out_i64
    lea rcx, s_missing
    xcall out_str
    mov rcx, [rsp+LOC+16]
    xcall out_i64
    lea rcx, s_dup
    xcall out_str
    mov rcx, [rsp+LOC+24]
    xcall out_i64
    lea rcx, s_bad
    xcall out_str
    mov rcx, [rsp+LOC+32]
    xcall out_i64
    lea rcx, s_each
    xcall out_str
    mov rcx, [rsp+LOC+40]
    xcall out_i64
    lea rcx, s_sep
    xcall out_str
    xcall out_clients
    lea rcx, s_end
    xcall out_str
    xcall out_flush
    EXIT
role_sub endp

; role_pub() - see emcli.asm. Clobbers volatiles.
; rbx = sent, rsi = start ticks, rdi = rate, r12 = count limit, r13 = dropped, r14 = client
; locals: [0..31] body
role_pub proc frame
    ENTRY 32, rbx, rsi, rdi, r12, r13, r14
    lea rcx, s_rate
    mov edx, 1000
    xcall opt_num
    mov rdi, rax
    lea rcx, s_count
    xor edx, edx
    xcall opt_num
    mov r12, rax
    mov r14, g_clients[0]
    xor ebx, ebx
    xor r13d, r13d
    xcall say_ready
    lea rcx, s_delay
    xor edx, edx
    xcall opt_num
    mov rcx, rax
    xcall linger
    xcall bus_qpc
    mov rsi, rax
tick:
    xcall bus_qpc
    sub rax, rsi
    mov [rsp+LOC+16], rax
    ; elapsed ms >= duration -> done
    mov ecx, 1000
    mul rcx
    mov [rsp+LOC+24], rax
    xcall bus_qpf
    mov rcx, rax
    mov rax, [rsp+LOC+24]
    xor edx, edx
    div rcx
    cmp rax, g_duration
    jae finished
    ; target = rate * elapsed ticks / qpf
    mov rax, [rsp+LOC+16]
    mul rdi
    div rcx
    test r12, r12
    jz emit
    cmp rax, r12
    cmova rax, r12
emit:
    mov [rsp+LOC+24], rax
emitloop:
    cmp rbx, [rsp+LOC+24]
    jae polled
    mov byte ptr [rsp+LOC], '['
    lea rcx, [rsp+LOC+1]
    mov rdx, rbx
    call fmt_u64
    mov byte ptr [rsp+LOC+1+rax], ']'
    lea r9, [rax+2]
    mov rcx, r14
    call bus_broker
    test rax, rax
    jnz @F
    inc r13
@@: mov rcx, r14
    mov rdx, g_topic
    lea r8, [rsp+LOC]
    xcall bus_emit
    inc rbx
    jmp emitloop
polled:
    test r12, r12
    jz @F
    cmp rbx, r12
    jae finished
@@: mov ecx, 1
    xcall bus_poll
    jmp tick
finished:
    lea rcx, s_settle
    mov edx, 300
    xcall opt_num
    mov rcx, rax
    xcall linger
    lea rcx, s_pubres
    xcall out_str
    mov rcx, rbx
    xcall out_i64
    lea rcx, s_dropped
    xcall out_str
    mov rcx, r13
    xcall out_i64
    lea rcx, s_sep
    xcall out_str
    xcall out_clients
    lea rcx, s_end
    xcall out_str
    xcall out_flush
    EXIT
role_pub endp

end
