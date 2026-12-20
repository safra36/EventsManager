; emcli roles for RPC: handler (serve), caller (concurrent call lanes), call (one call)
include emcli.inc

M_DOUBLE    equ 0
M_ECHO      equ 1
M_FAIL      equ 2
M_ANY       equ 2               ; caller expectation: accept any result
MAX_LANES   equ 4096
MAX_ERRS    equ 16
BACKOFF     equ 10              ; ms a lane waits after a failed call

LANE struct
    client      dq ?
    k           dq ?
    timer       BUS_TIMER <>
LANE ends

ERRK struct
    text        dq ?
    tlen        dq ?
    count       dq ?
ERRK ends

.data
s_mode      db "--mode", 0
s_expectm   db "--expect", 0
s_lanes     db "--lanes", 0
s_body      db "--body", 0
m_echo      db "echo", 0
m_fail      db "fail", 0
m_any       db "any", 0
s_emptyarr  db "[]", 0
s_badargs   db "bad args"
s_boom      db "boom"
s_wrong     db "wrong result"
s_hres      db '{"role":"handler","clients":', 0
s_served    db ',"served":', 0
s_cres      db '{"role":"caller","lanes":', 0
s_calls     db ',"calls":', 0
s_ok        db ',"ok":', 0
s_failed    db ',"failed":', 0
s_errors    db ',"errors":{', 0
s_gap       db '},"max_gap_ms":', 0
s_ffail     db ',"first_fail_ms":', 0
s_lfail     db ',"last_fail_ms":', 0
s_callok    db '{"role":"call","ok":true,"result":', 0
s_callerr   db '{"role":"call","ok":false,"error":', 0
s_colon     db ":", 0
s_sep       db ",", 0
s_end       db "}", 10, 0

align 8
g_mode      dd M_DOUBLE
g_stopping  dd 0
g_firstfail dq -1
g_lastfail  dq -1

.data?
align 8
g_hst       dq MAX_CLIENTS dup(?)
g_lanes     dq ?
g_nlanes    dq ?
g_next      dq ?
g_ncalls    dq ?
g_nok       dq ?
g_nfailed   dq ?
g_inflight  dq ?
g_lastok    dq ?
g_maxgap    dq ?
g_t0        dq ?
g_errs      ERRK MAX_ERRS dup(<>)
g_nerrs     dd ?
g_done      dd ?
g_status    dd ?
g_result    BUF <>

.code

; mode_of(rcx zstr or 0, edx default) -> eax M_*. Clobbers volatiles.
mode_of proc frame
    ENTRY 0, rbx, rsi
    mov rbx, rcx
    mov esi, edx
    test rbx, rbx
    jz dflt
    mov rcx, rbx
    lea rdx, m_echo
    xcall streq
    test eax, eax
    mov eax, M_ECHO
    jnz done
    mov rcx, rbx
    lea rdx, m_fail
    xcall streq
    test eax, eax
    mov eax, M_FAIL
    jnz done
    mov rcx, rbx
    lea rdx, m_any
    xcall streq
    test eax, eax
    mov eax, M_ANY
    jnz done
dflt:
    mov eax, esi
done:
    EXIT
mode_of endp

; streq(rcx zstr, rdx zstr) -> eax 1 equal. Leaf; clobbers rax, rcx, rdx.
streq proc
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
streq endp

; handler_cb(rcx served counter*, rdx msg) -> eax 0 RES / 1 ERR per --mode. Clobbers volatiles.
; rbx = msg
handler_cb proc frame
    ENTRY 32, rbx
    mov rbx, rdx
    inc qword ptr [rcx]
    cmp g_mode, M_ECHO
    je do_echo
    cmp g_mode, M_FAIL
    je fail
    mov rcx, [rbx].BUS_MSG.body
    mov rdx, [rbx].BUS_MSG.blen
    lea r8, [rsp+LOC]
    mov r9d, 4
    call bus_json_ints
    cmp rax, 1
    jl badargs
    mov rcx, [rbx].BUS_MSG.reply
    mov edx, 24
    xcall buf_reserve
    mov rcx, [rbx].BUS_MSG.reply
    add rax, [rcx].BUF.len
    mov rcx, rax
    mov rdx, [rsp+LOC]
    add rdx, rdx
    call bus_fmt_i64
    mov rcx, [rbx].BUS_MSG.reply
    add [rcx].BUF.len, rax
    xor eax, eax
    EXIT
do_echo:
    mov rcx, [rbx].BUS_MSG.reply
    mov rdx, [rbx].BUS_MSG.body
    mov r8, [rbx].BUS_MSG.blen
    xcall buf_append
    xor eax, eax
    EXIT
fail:
    mov rcx, [rbx].BUS_MSG.reply
    lea rdx, s_boom
    mov r8d, sizeof s_boom
    xcall buf_append
    mov eax, 1
    EXIT
badargs:
    mov rcx, [rbx].BUS_MSG.reply
    lea rdx, s_badargs
    mov r8d, sizeof s_badargs
    xcall buf_append
    mov eax, 1
    EXIT
handler_cb endp

; role_handler() - see emcli.asm. Clobbers volatiles.
; ebx = index, rsi = total served
role_handler proc frame
    ENTRY 0, rbx, rsi
    lea rcx, s_mode
    xcall opt_get
    mov rcx, rax
    mov edx, M_DOUBLE
    xcall mode_of
    mov g_mode, eax
    xor ebx, ebx
@@: mov ecx, 8
    xcall mem_zalloc
    lea rcx, g_hst
    mov [rcx+rbx*8], rax
    mov r9, rax
    lea rcx, g_clients
    mov rcx, [rcx+rbx*8]
    mov rdx, g_topic
    lea r8, handler_cb
    xcall bus_on
    inc ebx
    cmp ebx, g_nclients
    jb @B
    xor ecx, ecx
    xcall bus_poll
    xcall say_ready
    mov rcx, g_duration
    xcall run_for
    xor ebx, ebx
    xor esi, esi
@@: lea rcx, g_hst
    mov rcx, [rcx+rbx*8]
    add rsi, [rcx]
    inc ebx
    cmp ebx, g_nclients
    jb @B
    lea rcx, s_hres
    xcall out_str
    mov ecx, g_nclients
    xcall out_i64
    lea rcx, s_served
    xcall out_str
    mov rcx, rsi
    xcall out_i64
    lea rcx, s_sep
    xcall out_str
    xcall out_clients
    lea rcx, s_end
    xcall out_str
    xcall out_flush
    EXIT
role_handler endp

; lane_issue(rcx lane) - sends the lane's next call unless stopping. Clobbers volatiles.
; rbx = lane; locals: [0..31] body
lane_issue proc frame
    ENTRY 32, rbx
    mov rbx, rcx
    cmp g_stopping, 0
    jne done
    mov rdx, g_next
    inc g_next
    mov [rbx].LANE.k, rdx
    mov byte ptr [rsp+LOC], '['
    lea rcx, [rsp+LOC+1]
    call fmt_u64
    mov byte ptr [rsp+LOC+1+rax], ']'
    lea r9, [rax+2]
    inc g_inflight
    mov rcx, [rbx].LANE.client
    mov rdx, g_topic
    lea r8, [rsp+LOC]
    lea rax, caller_cb
    mov [rsp+ARG5], rax
    mov [rsp+ARG6], rbx
    xcall bus_call
done:
    EXIT
lane_issue endp

; record_fail(rcx text, rdx len) - counts a failure under its message. Clobbers volatiles.
; rbx = text, rsi = len, edi = index
record_fail proc frame
    ENTRY 0, rbx, rsi, rdi
    mov rbx, rcx
    mov rsi, rdx
    inc g_nfailed
    xcall bus_now
    sub rax, g_t0
    mov g_lastfail, rax
    cmp g_firstfail, -1
    jne @F
    mov g_firstfail, rax
@@: xor edi, edi
find:
    cmp edi, g_nerrs
    jae add_kind
    imul eax, edi, sizeof ERRK
    lea rcx, g_errs
    add rcx, rax
    cmp [rcx].ERRK.tlen, rsi
    jne skip
    mov [rsp+ARG5], rcx
    mov rcx, [rcx].ERRK.text
    mov rdx, rbx
    mov r8, rsi
    xcall mem_cmp
    mov rcx, [rsp+ARG5]
    test eax, eax
    jnz skip
    inc [rcx].ERRK.count
    EXIT
skip:
    inc edi
    jmp find
add_kind:
    cmp edi, MAX_ERRS
    jae done
    inc g_nerrs
    lea rcx, [rsi+1]
    xcall mem_alloc
    imul edx, edi, sizeof ERRK
    lea rdi, g_errs
    add rdi, rdx
    mov [rdi].ERRK.text, rax
    mov [rdi].ERRK.tlen, rsi
    mov [rdi].ERRK.count, 1
    mov rcx, rax
    mov rdx, rbx
    mov r8, rsi
    xcall mem_copy
done:
    EXIT
record_fail endp

; caller_cb(rcx lane, edx status, r8 data, r9 len) - checks the result, keeps the lane going
; (after a short back-off when the call failed). Clobbers volatiles.
; rbx = lane, rsi = data, rdi = len, r12d = failed
caller_cb proc frame
    ENTRY 32, rbx, rsi, rdi, r12
    mov rbx, rcx
    mov rsi, r8
    mov rdi, r9
    dec g_inflight
    inc g_ncalls
    mov r12d, 1
    test edx, edx
    jnz failed
    cmp g_mode, M_ANY
    je good
    ; expected text: 2k for double, [k] for echo
    cmp g_mode, M_ECHO
    je do_echo
    lea rcx, [rsp+LOC]
    mov rdx, [rbx].LANE.k
    add rdx, rdx
    call fmt_u64
    jmp compare
do_echo:
    mov byte ptr [rsp+LOC], '['
    lea rcx, [rsp+LOC+1]
    mov rdx, [rbx].LANE.k
    call fmt_u64
    mov byte ptr [rsp+LOC+1+rax], ']'
    add rax, 2
compare:
    cmp rax, rdi
    jne wrong
    lea rcx, [rsp+LOC]
    mov rdx, rsi
    mov r8, rdi
    xcall mem_cmp
    test eax, eax
    jnz wrong
good:
    xor r12d, r12d
    inc g_nok
    xcall bus_now
    mov rcx, g_lastok
    mov g_lastok, rax
    test rcx, rcx
    jz next
    sub rax, rcx
    cmp rax, g_maxgap
    jbe next
    mov g_maxgap, rax
    jmp next
wrong:
    lea rsi, s_wrong
    mov edi, sizeof s_wrong
failed:
    mov rcx, rsi
    mov rdx, rdi
    xcall record_fail
next:
    cmp g_stopping, 0
    jne done
    test r12d, r12d
    jnz backoff
    mov rcx, rbx
    xcall lane_issue
    jmp done
backoff:
    lea rcx, [rbx].LANE.timer
    mov edx, BACKOFF
    lea r8, lane_issue
    mov r9, rbx
    call bus_timer_start
done:
    EXIT
caller_cb endp

; role_caller() - see emcli.asm. Clobbers volatiles.
; rbx = index, rsi = lane
role_caller proc frame
    ENTRY 0, rbx, rsi
    lea rcx, s_expectm
    xcall opt_get
    mov rcx, rax
    mov edx, M_DOUBLE
    xcall mode_of
    mov g_mode, eax
    lea rcx, s_lanes
    mov edx, 10
    xcall opt_num
    test rax, rax
    jnz @F
    inc eax
@@: mov ecx, MAX_LANES
    cmp rax, rcx
    cmova rax, rcx
    mov g_nlanes, rax
    imul rcx, rax, sizeof LANE
    xcall mem_zalloc
    mov g_lanes, rax
    xor ebx, ebx
@@: imul rsi, rbx, sizeof LANE
    add rsi, g_lanes
    mov eax, ebx
    xor edx, edx
    div g_nclients
    lea rcx, g_clients
    mov rax, [rcx+rdx*8]
    mov [rsi].LANE.client, rax
    inc rbx
    cmp rbx, g_nlanes
    jb @B
    xcall say_ready
    xcall bus_now
    mov g_t0, rax
    xor ebx, ebx
@@: imul rcx, rbx, sizeof LANE
    add rcx, g_lanes
    xcall lane_issue
    inc rbx
    cmp rbx, g_nlanes
    jb @B
    mov rcx, g_duration
    xcall run_for
    mov g_stopping, 1
    xor ebx, ebx
@@: imul rcx, rbx, sizeof LANE
    add rcx, g_lanes
    lea rcx, [rcx].LANE.timer
    call bus_timer_stop
    inc rbx
    cmp rbx, g_nlanes
    jb @B
    ; in-flight calls settle by result, error or the library's own timeout
@@: cmp g_inflight, 0
    je report
    mov ecx, 100
    xcall bus_poll
    jmp @B
report:
    lea rcx, s_cres
    xcall out_str
    mov rcx, g_nlanes
    xcall out_i64
    lea rcx, s_calls
    xcall out_str
    mov rcx, g_ncalls
    xcall out_i64
    lea rcx, s_ok
    xcall out_str
    mov rcx, g_nok
    xcall out_i64
    lea rcx, s_failed
    xcall out_str
    mov rcx, g_nfailed
    xcall out_i64
    lea rcx, s_errors
    xcall out_str
    xor ebx, ebx
errs:
    cmp ebx, g_nerrs
    jae errsdone
    test ebx, ebx
    jz @F
    lea rcx, s_sep
    xcall out_str
@@: imul esi, ebx, sizeof ERRK
    lea rax, g_errs
    add rsi, rax
    mov rcx, [rsi].ERRK.text
    mov rdx, [rsi].ERRK.tlen
    xcall out_jstr
    lea rcx, s_colon
    xcall out_str
    mov rcx, [rsi].ERRK.count
    xcall out_i64
    inc ebx
    jmp errs
errsdone:
    lea rcx, s_gap
    xcall out_str
    mov rcx, g_maxgap
    xcall out_i64
    lea rcx, s_ffail
    xcall out_str
    mov rcx, g_firstfail
    xcall out_i64
    lea rcx, s_lfail
    xcall out_str
    mov rcx, g_lastfail
    xcall out_i64
    lea rcx, s_sep
    xcall out_str
    xcall out_clients
    lea rcx, s_end
    xcall out_str
    xcall out_flush
    EXIT
role_caller endp

; call_cb(rcx 0, edx status, r8 data, r9 len) - keeps the one-shot result. Clobbers volatiles.
call_cb proc frame
    ENTRY 0
    mov g_status, edx
    lea rcx, g_result
    mov rdx, r8
    mov r8, r9
    xcall buf_append
    mov g_done, 1
    EXIT
call_cb endp

; role_call() - see emcli.asm. Clobbers volatiles.
; rbx = body
role_call proc frame
    ENTRY 0, rbx
    lea rcx, s_body
    xcall opt_get
    lea rbx, s_emptyarr
    test rax, rax
    cmovnz rbx, rax
    xcall say_ready
    mov rcx, rbx
    call str_len
    mov r9, rax
    mov rcx, g_clients[0]
    mov rdx, g_topic
    mov r8, rbx
    lea rax, call_cb
    mov [rsp+ARG5], rax
    mov qword ptr [rsp+ARG6], 0
    xcall bus_call
    lea rcx, g_done
    xcall bus_run
    lea rcx, s_callok
    cmp g_status, 0
    je @F
    lea rcx, s_callerr
@@: xcall out_str
    mov rcx, g_result.data
    mov rdx, g_result.len
    xcall out_jstr
    lea rcx, s_end
    xcall out_str
    xcall out_flush
    EXIT
role_call endp

end
