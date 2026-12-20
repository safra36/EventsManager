; emcli.exe - role-based test tool that puts assembly clients into scenarios.
;
; usage: emcli <role> [--servers a:p,b:p] [--clients N] [--topic T] [--duration ms]
;              [--timeout ms] [--retry ms] [--identity id] [--psk hex] role options...
;   sub      subscribe to a numbered stream ([n] bodies); --expect N stops early once every
;            client has 0..N-1. Reports received/unique/missing/dup per all clients.
;   pub      publish [0], [1], ... on client 1: --rate R msgs/s (1000), --count N (0 = until
;            --duration), --settle ms (300) before reporting.
;   handler  serve the topic on every client: --mode double (default; [x] -> 2x) | echo | fail.
;   caller   --lanes L (10) concurrent call loops ([k] -> expects per --expect double|echo|any)
;            for --duration; reports calls/ok/failed/error kinds/max gap between successes.
;   call     one call with --body JSON (default []); prints the result or the error.
;   self     local paths on one client: emit to its own handler, local call fast path
;            (completion must not run inside bus_call), off() then the call goes remote.
; Env: BUS_SERVERS (default servers), BUS_PSK (Noise, 64 hex), BUS_IDENTITY.
; Output: {"event":"ready",...} once connected (and subscribed), then one JSON result line.
; Exit code 0, or 2 when the initial connect fails ({"event":"error",...}).
include emcli.inc

.data
s_servers   db "--servers", 0
s_clients   db "--clients", 0
s_topicopt  db "--topic", 0
s_duropt    db "--duration", 0
s_timeout   db "--timeout", 0
s_retry     db "--retry", 0
s_identopt  db "--identity", 0
s_pskopt    db "--psk", 0
s_envsrv    db "BUS_SERVERS", 0
s_envpsk    db "BUS_PSK", 0
s_envid     db "BUS_IDENTITY", 0
s_defsrv    db "127.0.0.1:4000", 0
s_seq       db "seq", 0
s_svc       db "svc", 0
r_sub       db "sub", 0
r_pub       db "pub", 0
r_handler   db "handler", 0
r_caller    db "caller", 0
r_call      db "call", 0
r_self      db "self", 0
s_usage     db "usage: emcli sub|pub|handler|caller|call|self [--servers a:p,...] [--clients N] [--topic T] [--duration ms] ...", 0
s_badpsk    db "emcli: psk must be 64 hex chars", 0
s_connerr   db '{"event":"error","error":"connect failed","role":"', 0
s_ready     db '{"event":"ready","role":"', 0
s_endq      db '",', 0
s_close     db "}", 10, 0
s_brokers   db '"brokers":[', 0
s_moves     db '],"moves":', 0
s_reconn    db ',"reconnects":', 0
s_redir     db ',"redirects":', 0
s_ddrop     db ',"dedup_dropped":', 0
s_moved     db ',"moved":', 0
s_null      db "null", 0
s_comma     db ",", 0
s_quote     db '"', 0
s_esc       db "\", 0
s_colon     db ":", 0

align 8
g_nclients  dd 1
g_stop      dd 0
g_duration  dq 5000
g_topic     dq 0

.data?
align 8
g_clients   dq MAX_CLIENTS dup(?)
g_opts      BUS_OPTS <>
g_psk       db 32 dup(?)
g_envsrv    db 1024 dup(?)
g_envpsk    db 256 dup(?)
g_envid     db 256 dup(?)
g_role      dq ?

.code

; zeq(rcx zstr, rdx zstr) -> eax 1 equal. Leaf; clobbers rax, rcx, rdx.
zeq proc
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
zeq endp

; opt_get(rcx name zstr) -> rax value zstr of "--name value", or 0. Clobbers volatiles.
opt_get proc frame
    ENTRY 0, rbx, rsi
    mov rsi, rcx
    mov ebx, 2
next:
    lea eax, [ebx+1]
    cmp eax, g_argc
    jae none
    lea rax, g_argv
    mov rcx, [rax+rbx*8]
    mov rdx, rsi
    call zeq
    test eax, eax
    jnz found
    inc ebx
    jmp next
found:
    lea rax, g_argv
    mov rax, [rax+rbx*8+8]
    EXIT
none:
    xor eax, eax
    EXIT
opt_get endp

; opt_num(rcx name, rdx default) -> rax numeric value (u32) or the default. Clobbers volatiles.
opt_num proc frame
    ENTRY 0, rbx, rsi
    mov rsi, rdx
    xcall opt_get
    test rax, rax
    jz dflt
    mov rbx, rax
    mov rcx, rax
    call str_len
    mov rcx, rbx
    mov rdx, rax
    call parse_u32
    cmp rax, -1
    je dflt
    EXIT
dflt:
    mov rax, rsi
    EXIT
opt_num endp

; env_get(rcx name, rdx buf, r8d size) -> rax buf if set and non-empty, else 0. Clobbers volatiles.
env_get proc frame
    ENTRY 0, rbx, rsi
    mov rbx, rdx
    mov esi, r8d
    xcall GetEnvironmentVariableA
    test eax, eax
    jz none
    cmp eax, esi
    jae none
    mov rax, rbx
    EXIT
none:
    xor eax, eax
    EXIT
env_get endp

; out_jstr(rcx ptr, rdx len) - a JSON string literal (escapes quotes, backslashes, control
; characters). Clobbers volatiles.
; rbx = cursor, rsi = end
out_jstr proc frame
    ENTRY 16, rbx, rsi
    mov rbx, rcx
    lea rsi, [rcx+rdx]
    lea rcx, s_quote
    xcall out_str
next:
    cmp rbx, rsi
    jae done
    movzx eax, byte ptr [rbx]
    cmp eax, '"'
    je escaped
    cmp eax, '\'
    je escaped
    cmp eax, 20h
    jb control
    mov rcx, rbx
    mov edx, 1
    xcall out_mem
    inc rbx
    jmp next
escaped:
    lea rcx, s_esc
    xcall out_str
    mov rcx, rbx
    mov edx, 1
    xcall out_mem
    inc rbx
    jmp next
control:
    ; \u00XX
    mov dword ptr [rsp+LOC], '00u\'
    lea rcx, [rsp+LOC+4]
    mov edx, eax
    mov r8d, 2
    call fmt_hex
    lea rcx, [rsp+LOC]
    mov edx, 6
    xcall out_mem
    inc rbx
    jmp next
done:
    lea rcx, s_quote
    xcall out_str
    EXIT
out_jstr endp

; out_key(rcx zstr) - writes ,"key": Clobbers volatiles.
out_key proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    lea rcx, s_comma
    xcall out_str
    mov rcx, rbx
    call str_len
    mov rcx, rbx
    mov rdx, rax
    xcall out_jstr
    lea rcx, s_colon
    xcall out_str
    EXIT
out_key endp

; out_clients() - "brokers":[...],"moves":M,"reconnects":R,"redirects":X,"dedup_dropped":D,
; "moved":K over all clients (no leading comma). Clobbers volatiles.
; ebx = index, rsi = client; locals: [0..31] stats, [32..63] sums, [64] moved clients
out_clients proc frame
    ENTRY 80, rbx, rsi
    xor eax, eax
    mov [rsp+LOC+32], rax
    mov [rsp+LOC+40], rax
    mov [rsp+LOC+48], rax
    mov [rsp+LOC+56], rax
    mov [rsp+LOC+64], rax
    lea rcx, s_brokers
    xcall out_str
    xor ebx, ebx
next:
    cmp ebx, g_nclients
    jae sums
    test ebx, ebx
    jz @F
    lea rcx, s_comma
    xcall out_str
@@: lea rax, g_clients
    mov rsi, [rax+rbx*8]
    mov rcx, rsi
    call bus_broker
    test rax, rax
    jz nobroker
    mov rcx, rax
    mov [rsp+LOC], rax
    call str_len
    mov rdx, rax
    mov rcx, [rsp+LOC]
    xcall out_jstr
    jmp stats
nobroker:
    lea rcx, s_null
    xcall out_str
stats:
    mov rcx, rsi
    lea rdx, [rsp+LOC]
    call bus_stats
    mov rax, [rsp+LOC]
    add [rsp+LOC+32], rax
    test rax, rax
    jz @F
    inc qword ptr [rsp+LOC+64]
@@: mov rax, [rsp+LOC+8]
    add [rsp+LOC+40], rax
    mov rax, [rsp+LOC+16]
    add [rsp+LOC+48], rax
    mov rax, [rsp+LOC+24]
    add [rsp+LOC+56], rax
    inc ebx
    jmp next
sums:
    lea rcx, s_moves
    xcall out_str
    mov rcx, [rsp+LOC+32]
    xcall out_i64
    lea rcx, s_reconn
    xcall out_str
    mov rcx, [rsp+LOC+40]
    xcall out_i64
    lea rcx, s_redir
    xcall out_str
    mov rcx, [rsp+LOC+48]
    xcall out_i64
    lea rcx, s_ddrop
    xcall out_str
    mov rcx, [rsp+LOC+56]
    xcall out_i64
    lea rcx, s_moved
    xcall out_str
    mov rcx, [rsp+LOC+64]
    xcall out_i64
    EXIT
out_clients endp

; run_for(rcx ms) - runs the loop for ms or until g_stop. Clobbers volatiles.
run_for proc frame
    ENTRY 0, rbx
    xcall bus_now
    lea rbx, [rax+rcx]
@@: cmp g_stop, 0
    jne done
    xcall bus_now
    cmp rax, rbx
    jae done
    mov rcx, rbx
    sub rcx, rax
    xcall bus_poll
    jmp @B
done:
    EXIT
run_for endp

; linger(rcx ms) - runs the loop for ms regardless of g_stop. Clobbers volatiles.
linger proc frame
    ENTRY 0, rbx
    xcall bus_now
    lea rbx, [rax+rcx]
@@: xcall bus_now
    cmp rax, rbx
    jae done
    mov rcx, rbx
    sub rcx, rax
    xcall bus_poll
    jmp @B
done:
    EXIT
linger endp

; say_ready() - prints the ready event with the brokers each client is on. Clobbers volatiles.
say_ready proc frame
    ENTRY 0
    lea rcx, s_ready
    xcall out_str
    mov rcx, g_role
    xcall out_str
    lea rcx, s_endq
    xcall out_str
    xcall out_clients
    lea rcx, s_close
    xcall out_str
    xcall out_flush
    EXIT
say_ready endp

; rbx = role handler, esi = client index
start proc frame
    ENTRY 0, rbx, rsi
    xcall crash_install
    xcall bus_init
    xcall args_parse
    cmp eax, 2
    jb usage
    mov rax, g_argv[8]
    mov g_role, rax
    ; role -> procedure and default topic
    lea rbx, role_sub
    lea rsi, s_seq
    mov rcx, g_role
    lea rdx, r_sub
    call zeq
    test eax, eax
    jnz known
    lea rbx, role_pub
    mov rcx, g_role
    lea rdx, r_pub
    call zeq
    test eax, eax
    jnz known
    lea rbx, role_handler
    lea rsi, s_svc
    mov rcx, g_role
    lea rdx, r_handler
    call zeq
    test eax, eax
    jnz known
    lea rbx, role_caller
    mov rcx, g_role
    lea rdx, r_caller
    call zeq
    test eax, eax
    jnz known
    lea rbx, role_call
    mov rcx, g_role
    lea rdx, r_call
    call zeq
    test eax, eax
    jnz known
    lea rbx, role_self
    mov rcx, g_role
    lea rdx, r_self
    call zeq
    test eax, eax
    jz usage
known:
    lea rcx, s_topicopt
    xcall opt_get
    test rax, rax
    cmovz rax, rsi
    mov g_topic, rax
    lea rcx, s_duropt
    mov edx, 5000
    xcall opt_num
    mov g_duration, rax
    lea rcx, s_clients
    mov edx, 1
    xcall opt_num
    test eax, eax
    jz usage
    cmp eax, MAX_CLIENTS
    ja usage
    mov g_nclients, eax
    lea rcx, s_timeout
    xor edx, edx
    xcall opt_num
    mov g_opts.timeout, eax
    lea rcx, s_retry
    xor edx, edx
    xcall opt_num
    mov g_opts.retry, eax
    ; servers: --servers, else BUS_SERVERS, else the default
    lea rcx, s_servers
    xcall opt_get
    test rax, rax
    jnz @F
    lea rcx, s_envsrv
    lea rdx, g_envsrv
    mov r8d, sizeof g_envsrv
    xcall env_get
    lea rcx, s_defsrv
    test rax, rax
    cmovz rax, rcx
@@: mov g_opts.servers, rax
    lea rcx, s_identopt
    xcall opt_get
    test rax, rax
    jnz @F
    lea rcx, s_envid
    lea rdx, g_envid
    mov r8d, sizeof g_envid
    xcall env_get
@@: mov g_opts.identity, rax
    lea rcx, s_pskopt
    xcall opt_get
    test rax, rax
    jnz @F
    lea rcx, s_envpsk
    lea rdx, g_envpsk
    mov r8d, sizeof g_envpsk
    xcall env_get
    test rax, rax
    jz connect
@@: mov rcx, rax
    lea rdx, g_psk
    call bus_parse_psk
    test eax, eax
    jnz badpsk
    lea rax, g_psk
    mov g_opts.psk, rax
connect:
    xor esi, esi
@@: lea rcx, g_opts
    xcall bus_open
    lea rcx, g_clients
    mov [rcx+rsi*8], rax
    inc esi
    cmp esi, g_nclients
    jb @B
    xor esi, esi
@@: lea rcx, g_clients
    mov rcx, [rcx+rsi*8]
    xcall bus_wait
    test eax, eax
    jnz connfail
    inc esi
    cmp esi, g_nclients
    jb @B
    xcall rbx
    xor esi, esi
@@: lea rcx, g_clients
    mov rcx, [rcx+rsi*8]
    xcall bus_close
    inc esi
    cmp esi, g_nclients
    jb @B
    mov ecx, 200
    xcall linger
    xor ecx, ecx
    xcall ExitProcess
connfail:
    lea rcx, s_connerr
    xcall out_str
    mov rcx, g_role
    xcall out_str
    lea rcx, s_quote
    xcall out_str
    lea rcx, s_close
    xcall out_str
    xcall out_flush
    mov ecx, 2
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
