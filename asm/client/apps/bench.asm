; bench.exe <port> - the Go bench workload (go/cmd/bench/main.go) with the same output format.
; Two clients in one process: B subscribes and serves "add", A publishes and calls.
include apps.inc

MSGS        equ 500000
CALLS       equ 200000
WINDOW      equ 1000
LATENCY     equ 10000

.data
s_tick      db "tick", 0
s_add       db "add", 0
s_args      db "[1,2]"
s_ident     db "bench", 0
s_pskenv    db "BUS_PSK", 0
s_host      db "127.0.0.1:", 0
s_head      db "asm ml64 x86-64, ", 0
s_msgs      db " msgs, ", 0
s_calls     db " calls", 10, 10, 0
s_plain     db "plain TCP", 0
s_noise     db "Noise PSK", 0
s_on        db ", server on :", 0
s_pubsub    db "  pub/sub   ", 0
s_nl        db 10, 0
s_msgps     db " msg/s", 10, 0
s_rpc       db "  rpc       ", 0
s_inflight  db " calls/s (", 0
s_load      db " in flight), under load ", 0
s_lat       db "  latency   ", 0
s_seq       db " (sequential)", 10, 0
s_p50       db "p50 ", 0
s_p99       db 0C2h, 0B5h, "s  p99 ", 0
s_us        db 0C2h, 0B5h, "s", 0
s_usage     db "usage: bench <port>", 0
s_badpsk    db "BUS_PSK: psk must be 32 bytes (64 hex chars)", 0
s_noconn    db "connect failed", 0
s_badres    db "bad result", 0
s_callerr   db "call failed: ", 0
s_bad       db "bad args"

align 8
g_count     dq 0
g_done      dd 0
g_sent      dq 0
g_finished  dq 0
g_target    dq 0
g_a         dq 0

.data?
align 8
g_opts      BUS_OPTS <>
g_psk       db 32 dup(?)
g_envbuf    db 256 dup(?)
g_server    db 64 dup(?)
g_start     dq CALLS dup(?)
g_ts        dq CALLS dup(?)

.code

; tick_cb(rcx ctx, rdx msg) -> eax 0. Counts deliveries. Clobbers volatiles.
tick_cb proc
    inc g_count
    cmp g_count, MSGS
    jb @F
    mov g_done, 1
@@: xor eax, eax
    ret
tick_cb endp

; add_cb(rcx ctx, rdx msg) -> eax 0 RES / 1 ERR. Decodes the JSON args and encodes the sum,
; like the other implementations' handlers. Clobbers volatiles.
; rbx = msg
add_cb proc frame
    ENTRY 16, rbx
    mov rbx, rdx
    mov rcx, [rbx].BUS_MSG.body
    mov rdx, [rbx].BUS_MSG.blen
    lea r8, [rsp+LOC]
    mov r9d, 2
    call bus_json_ints
    cmp rax, 2
    jne bad
    mov rcx, [rbx].BUS_MSG.reply
    mov edx, 24
    xcall buf_reserve
    mov rcx, [rbx].BUS_MSG.reply
    mov rcx, [rcx].BUF.len
    add rcx, rax
    mov rdx, [rsp+LOC]
    add rdx, [rsp+LOC+8]
    call bus_fmt_i64
    mov rcx, [rbx].BUS_MSG.reply
    add [rcx].BUF.len, rax
    xor eax, eax
    EXIT
bad:
    mov rcx, [rbx].BUS_MSG.reply
    lea rdx, s_bad
    mov r8d, sizeof s_bad
    xcall buf_append
    mov eax, 1
    EXIT
add_cb endp

; issue() - sends call number g_sent. Clobbers volatiles.
issue proc frame
    ENTRY 0, rbx
    mov rbx, g_sent
    inc g_sent
    xcall bus_qpc
    lea rcx, g_start
    mov [rcx+rbx*8], rax
    mov rcx, g_a
    lea rdx, s_add
    lea r8, s_args
    mov r9d, sizeof s_args
    lea rax, rpc_cb
    mov [rsp+ARG5], rax
    mov [rsp+ARG6], rbx
    xcall bus_call
    EXIT
issue endp

; rpc_cb(rcx index, edx status, r8 data, r9 len) - records the latency and keeps the
; window full. Clobbers volatiles.
rpc_cb proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    test edx, edx
    jnz failed
    cmp r9, 1
    jne badres
    cmp byte ptr [r8], '3'
    jne badres
    xcall bus_qpc
    lea rcx, g_start
    sub rax, [rcx+rbx*8]
    lea rcx, g_ts
    mov [rcx+rbx*8], rax
    inc g_finished
    mov rax, g_finished
    cmp rax, g_target
    jae alldone
    mov rax, g_sent
    cmp rax, g_target
    jae done
    xcall issue
    jmp done
alldone:
    mov g_done, 1
done:
    EXIT
badres:
    lea rcx, s_badres
    xcall fatal
failed:
    mov rbx, r8
    mov [rsp+ARG5], r9
    lea rcx, s_callerr
    xcall out_str
    mov rcx, rbx
    mov rdx, [rsp+ARG5]
    xcall out_mem
    xcall out_flush
    lea rcx, s_badres
    xcall fatal
rpc_cb endp

; heapsort(rcx qword* a, rdx n) - ascending, in place. Clobbers volatiles.
; rbx = a, rsi = n (heap size), rdi = start
heapsort proc frame
    ENTRY 0, rbx, rsi, rdi
    mov rbx, rcx
    mov rsi, rdx
    mov rdi, rdx
    shr rdi, 1
build:
    test rdi, rdi
    jz extract
    dec rdi
    mov rcx, rdi
    mov rdx, rsi
    call sift
    jmp build
extract:
    cmp rsi, 1
    jbe done
    dec rsi
    mov rax, [rbx]
    mov rcx, [rbx+rsi*8]
    mov [rbx], rcx
    mov [rbx+rsi*8], rax
    xor ecx, ecx
    mov rdx, rsi
    call sift
    jmp extract
done:
    EXIT
; sift: rbx = array, rcx = root, rdx = size; moves the root value down. Clobbers rax, rcx, r8-r10.
sift:
    mov r10, [rbx+rcx*8]
siftloop:
    lea r8, [rcx*2+1]
    cmp r8, rdx
    jae place
    lea r9, [r8+1]
    cmp r9, rdx
    jae @F
    mov rax, [rbx+r9*8]
    cmp rax, [rbx+r8*8]
    cmova r8, r9
@@: mov rax, [rbx+r8*8]
    cmp rax, r10
    jbe place
    mov [rbx+rcx*8], rax
    mov rcx, r8
    jmp siftloop
place:
    mov [rbx+rcx*8], r10
    ret
heapsort endp

; us(rcx ticks) -> rax rounded microseconds. Clobbers rdx, rcx.
us proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    xcall bus_qpf
    mov rcx, rax
    mov rax, rbx
    mov edx, 1000000
    mul rdx
    mov rbx, rcx
    shr rbx, 1
    add rax, rbx
    adc rdx, 0
    div rcx
    EXIT
us endp

; rate(rcx n, rdx ticks) -> rax rounded n per second. Clobbers volatiles.
rate proc frame
    ENTRY 0, rbx, rsi
    mov rbx, rcx
    mov rsi, rdx
    xcall bus_qpf
    mul rbx
    mov rcx, rsi
    shr rcx, 1
    add rax, rcx
    adc rdx, 0
    div rsi
    EXIT
rate endp

; pct(rcx n) - sorts g_ts[0..n) and prints "p50 Xµs  p99 Yµs". Clobbers volatiles.
pct proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    lea rcx, g_ts
    mov rdx, rbx
    xcall heapsort
    lea rcx, s_p50
    xcall out_str
    mov rax, rbx
    shr rax, 1
    lea rcx, g_ts
    mov rcx, [rcx+rax*8]
    xcall us
    mov rcx, rax
    xcall out_i64
    lea rcx, s_p99
    xcall out_str
    imul rax, rbx, 99
    xor edx, edx
    mov ecx, 100
    div rcx
    lea rcx, g_ts
    mov rcx, [rcx+rax*8]
    xcall us
    mov rcx, rax
    xcall out_i64
    lea rcx, s_us
    xcall out_str
    EXIT
pct endp

; connect_one() -> rax client (fatal on failure). Clobbers volatiles.
connect_one proc frame
    ENTRY 0, rbx
    lea rcx, g_opts
    xcall bus_open
    mov rbx, rax
    mov rcx, rax
    xcall bus_wait
    test eax, eax
    jnz fail
    mov rax, rbx
    EXIT
fail:
    lea rcx, s_noconn
    xcall fatal
connect_one endp

; wait_ms(ecx ms) - keeps the loop running for ms. Clobbers volatiles.
wait_ms proc frame
    ENTRY 0, rbx
    xcall bus_now
    mov rbx, rax
    add rbx, rcx
@@: xcall bus_now
    cmp rax, rbx
    jae done
    mov ecx, 1
    xcall bus_poll
    jmp @B
done:
    EXIT
wait_ms endp

; rbx = client B, rsi = start ticks, rdi = message index, r12 = port
start proc frame
    ENTRY 32, rbx, rsi, rdi, r12, r13
    xcall crash_install
    xcall bus_init
    xcall args_parse
    cmp eax, 2
    jb usage
    mov rcx, g_argv[8]
    mov rbx, rcx
    call str_len
    mov rcx, rbx
    mov rdx, rax
    call parse_u32
    test eax, eax
    jz usage
    cmp rax, 65535
    ja usage
    mov r12, rax
    lea rcx, g_server
    lea rdx, s_host
    mov r8d, 10
    xcall mem_copy
    lea rcx, g_server+10
    mov rdx, r12
    call fmt_u64
    lea rcx, g_server
    mov byte ptr [rcx+rax+10], 0
    mov g_opts.servers, rcx
    lea rax, s_ident
    mov g_opts.identity, rax
    mov g_opts.timeout, 60000
    lea r13, s_plain
    lea rcx, s_pskenv
    lea rdx, g_envbuf
    mov r8d, sizeof g_envbuf
    xcall GetEnvironmentVariableA
    test eax, eax
    jz connect
    lea rcx, g_envbuf
    lea rdx, g_psk
    call bus_parse_psk
    test eax, eax
    jnz badpsk
    lea rax, g_psk
    mov g_opts.psk, rax
    lea r13, s_noise
connect:
    xcall connect_one
    mov g_a, rax
    xcall connect_one
    mov rbx, rax
    mov rcx, rbx
    lea rdx, s_add
    lea r8, add_cb
    xor r9d, r9d
    xcall bus_on
    lea rcx, s_head
    xcall out_str
    mov ecx, MSGS
    xcall out_comma
    lea rcx, s_msgs
    xcall out_str
    mov ecx, CALLS
    xcall out_comma
    lea rcx, s_calls
    xcall out_str
    mov rcx, r13
    xcall out_str
    lea rcx, s_on
    xcall out_str
    mov rcx, r12
    xcall out_i64
    lea rcx, s_nl
    xcall out_str
    xcall out_flush

    ; pub/sub, including the 50 ms subscribe settle like the Go and Node benches
    xcall bus_qpc
    mov rsi, rax
    mov rcx, rbx
    lea rdx, s_tick
    lea r8, tick_cb
    xor r9d, r9d
    xcall bus_on
    mov ecx, 50
    xcall wait_ms
    xor edi, edi
emit:
    cmp edi, MSGS
    jae emitted
    mov byte ptr [rsp+LOC], '['
    lea rcx, [rsp+LOC+1]
    mov edx, edi
    call fmt_u64
    mov byte ptr [rsp+LOC+1+rax], ']'
    lea r9, [rax+2]
    mov rcx, g_a
    lea rdx, s_tick
    lea r8, [rsp+LOC]
    xcall bus_emit
    inc edi
    test edi, 4095
    jnz emit
    ; let the subscriber drain while publishing instead of queueing everything first
    xor ecx, ecx
    xcall bus_poll
    jmp emit
emitted:
    lea rcx, g_done
    xcall bus_run
    xcall bus_qpc
    sub rax, rsi
    mov rdx, rax
    mov ecx, MSGS
    xcall rate
    mov rsi, rax
    lea rcx, s_pubsub
    xcall out_str
    mov rcx, rsi
    xcall out_comma
    lea rcx, s_msgps
    xcall out_str
    xcall out_flush

    ; rpc with WINDOW calls in flight
    mov g_done, 0
    mov g_target, CALLS
    xcall bus_qpc
    mov rsi, rax
    xor edi, edi
@@: xcall issue
    inc edi
    cmp edi, WINDOW
    jb @B
    lea rcx, g_done
    xcall bus_run
    xcall bus_qpc
    sub rax, rsi
    mov rdx, rax
    mov ecx, CALLS
    xcall rate
    mov rsi, rax
    lea rcx, s_rpc
    xcall out_str
    mov rcx, rsi
    xcall out_comma
    lea rcx, s_inflight
    xcall out_str
    mov ecx, WINDOW
    xcall out_i64
    lea rcx, s_load
    xcall out_str
    mov ecx, CALLS
    xcall pct
    lea rcx, s_nl
    xcall out_str
    xcall out_flush

    ; sequential latency: each completion issues the next call
    mov g_done, 0
    mov g_sent, 0
    mov g_finished, 0
    mov g_target, LATENCY
    xcall issue
    lea rcx, g_done
    xcall bus_run
    lea rcx, s_lat
    xcall out_str
    mov ecx, LATENCY
    xcall pct
    lea rcx, s_seq
    xcall out_str
    xcall out_flush
    mov rcx, g_a
    xcall bus_close
    mov rcx, rbx
    xcall bus_close
    mov ecx, 100
    xcall wait_ms
    xor ecx, ecx
    xcall ExitProcess
usage:
    lea rcx, s_usage
    xcall fatal
badpsk:
    lea rcx, s_badpsk
    xcall fatal
    EXIT
start endp

end
