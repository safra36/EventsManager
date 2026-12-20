; emcli role "self": local delivery paths on one client - emit to an own handler, the local
; call fast path (completion deferred to a later turn), and off() sending later calls remote.
include emcli.inc

.data
s_args5     db "[5]"
s_args21    db "[21]"
s_args1     db "[1]"
s_res1      db '{"role":"self","emit_local_pubs":', 0
s_res2      db ',"pubs_after_wait":', 0
s_res3      db ',"cb_inside_call":', 0
s_res4      db ',"local_ok":', 0
s_res5      db ',"local_result":', 0
s_res6      db ',"remote_ok":', 0
s_res7      db ',"after_off":', 0
s_end       db "}", 10, 0
s_true      db "true", 0
s_false     db "false", 0

align 8
g_pubs      dq 0
g_reqs      dq 0
g_incall    dd 0
g_inside    dd 0
g_done      dd 0
g_status    dd 0

.data?
align 8
g_res       BUF <>

.code

; self_cb(rcx 0, rdx msg) -> eax 0: counts PUBs, doubles the first argument of a REQ.
; Clobbers volatiles.
; rbx = msg
self_cb proc frame
    ENTRY 32, rbx
    mov rbx, rdx
    cmp [rbx].BUS_MSG.kind, BUS_PUB
    jne req
    inc g_pubs
    xor eax, eax
    EXIT
req:
    inc g_reqs
    mov rcx, [rbx].BUS_MSG.body
    mov rdx, [rbx].BUS_MSG.blen
    lea r8, [rsp+LOC]
    mov r9d, 4
    call bus_json_ints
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
self_cb endp

; done_cb(rcx 0, edx status, r8 data, r9 len) - keeps the result. Clobbers volatiles.
done_cb proc frame
    ENTRY 0
    mov eax, g_incall
    or g_inside, eax
    mov g_status, edx
    mov g_res.len, 0
    lea rcx, g_res
    mov rdx, r8
    mov r8, r9
    xcall buf_append
    mov g_done, 1
    EXIT
done_cb endp

; call_wait(rcx body, rdx len) - one call on client 1, flagging a callback that fires inside
; bus_call; runs the loop until it completes. Clobbers volatiles.
call_wait proc frame
    ENTRY 0
    mov r8, rcx
    mov r9, rdx
    mov g_done, 0
    mov g_incall, 1
    mov rcx, g_clients[0]
    mov rdx, g_topic
    lea rax, done_cb
    mov [rsp+ARG5], rax
    mov qword ptr [rsp+ARG6], 0
    xcall bus_call
    mov g_incall, 0
    lea rcx, g_done
    xcall bus_run
    EXIT
call_wait endp

; out_bool(ecx flag). Clobbers volatiles.
out_bool proc frame
    ENTRY 0
    lea rax, s_true
    lea rdx, s_false
    test ecx, ecx
    cmovz rax, rdx
    mov rcx, rax
    xcall out_str
    EXIT
out_bool endp

; role_self() - see the file header. Clobbers volatiles.
; rbx = client
role_self proc frame
    ENTRY 0, rbx
    mov rbx, g_clients[0]
    mov rcx, rbx
    mov rdx, g_topic
    lea r8, self_cb
    xor r9d, r9d
    xcall bus_on
    xcall say_ready
    mov rcx, rbx
    mov rdx, g_topic
    lea r8, s_args5
    mov r9d, sizeof s_args5
    xcall bus_emit
    lea rcx, s_res1
    xcall out_str
    mov rcx, g_pubs
    xcall out_i64
    ; the broker never echoes a PUB to its sender, so the count must stay 1
    mov ecx, 300
    xcall linger
    lea rcx, s_res2
    xcall out_str
    mov rcx, g_pubs
    xcall out_i64
    lea rcx, s_args21
    mov edx, sizeof s_args21
    xcall call_wait
    lea rcx, s_res3
    xcall out_str
    mov ecx, g_inside
    xcall out_bool
    lea rcx, s_res4
    xcall out_str
    xor ecx, ecx
    cmp g_status, 0
    sete cl
    xcall out_bool
    lea rcx, s_res5
    xcall out_str
    mov rcx, g_res.data
    mov rdx, g_res.len
    xcall out_jstr
    mov rcx, rbx
    mov rdx, g_topic
    xcall bus_off
    lea rcx, s_args1
    mov edx, sizeof s_args1
    xcall call_wait
    lea rcx, s_res6
    xcall out_str
    xor ecx, ecx
    cmp g_status, 0
    sete cl
    xcall out_bool
    lea rcx, s_res7
    xcall out_str
    mov rcx, g_res.data
    mov rdx, g_res.len
    xcall out_jstr
    lea rcx, s_end
    xcall out_str
    xcall out_flush
    EXIT
role_self endp

end
