; Pending requests (SPEC 4.3): broker rid -> {from, orig rid, to, at}.
; Broker rids are a sequential counter, so `rid & mask` spreads them evenly over the
; buckets. Entries are also on a list in creation order, which is age order: the sweep
; stops at the first entry that is not expired. Freed nodes are kept for reuse.
include server.inc

.data
g_pb        dq 0                ; bucket array (PEND*)
g_pmask     dd 0
g_pcount    dd 0
g_rid       dd 0
g_phead     dq 0                ; oldest
g_ptail     dq 0
g_pfree     dq 0                ; free nodes, linked through hnext
s_timeout   db "timeout"
TIMEOUT_LEN equ $ - s_timeout
s_gone      db "handler disconnected"
GONE_LEN    equ $ - s_gone

.code

; pending_init() - allocates the bucket array. Clobbers volatiles.
pending_init proc frame
    ENTRY 0
    mov g_pmask, 4095
    mov ecx, 4096 * 8
    xcall mem_zalloc
    mov g_pb, rax
    EXIT
pending_init endp

; pending_add(rcx from, edx orig rid, r8 to) -> eax broker rid. Clobbers volatiles.
; rbx = node, rsi = from, edi = orig, r12 = to
pending_add proc frame
    ENTRY 0, rbx, rsi, rdi, r12
    mov rsi, rcx
    mov edi, edx
    mov r12, r8
    mov rbx, g_pfree
    test rbx, rbx
    jz fresh
    mov rax, [rbx].PEND.hnext
    mov g_pfree, rax
    jmp fill
fresh:
    mov ecx, sizeof PEND
    xcall mem_alloc
    mov rbx, rax
fill:
    inc g_rid
    mov eax, g_rid
    mov [rbx].PEND.rid, eax
    mov [rbx].PEND.orig, edi
    mov [rbx].PEND.from, rsi
    mov [rbx].PEND.to, r12
    mov rax, g_now
    mov [rbx].PEND.at, rax
    inc [rsi].CONN.pend
    inc [r12].CONN.pend
    mov rax, g_ptail
    mov [rbx].PEND.prev, rax
    mov [rbx].PEND.next, 0
    test rax, rax
    jz first
    mov [rax].PEND.next, rbx
    jmp linked
first:
    mov g_phead, rbx
linked:
    mov g_ptail, rbx
    mov eax, [rbx].PEND.rid
    and eax, g_pmask
    mov rcx, g_pb
    mov rdx, [rcx+rax*8]
    mov [rbx].PEND.hnext, rdx
    mov [rcx+rax*8], rbx
    inc g_pcount
    mov eax, g_pcount
    cmp eax, g_pmask
    jbe @F
    call grow
@@: mov eax, [rbx].PEND.rid
    EXIT
pending_add endp

; grow() - doubles the buckets and rehashes every entry by walking the age list
; (the age list holds exactly the hashed entries). Clobbers volatiles.
grow proc frame
    ENTRY 0, rbx
    mov rcx, g_pb
    xcall mem_free
    mov eax, g_pmask
    lea eax, [rax*2+1]
    mov g_pmask, eax
    lea ecx, [rax*8+8]
    xcall mem_zalloc
    mov g_pb, rax
    mov rbx, g_phead
@@: test rbx, rbx
    jz done
    mov eax, [rbx].PEND.rid
    and eax, g_pmask
    mov rcx, g_pb
    mov rdx, [rcx+rax*8]
    mov [rbx].PEND.hnext, rdx
    mov [rcx+rax*8], rbx
    mov rbx, [rbx].PEND.next
    jmp @B
done:
    EXIT
grow endp

; pending_find(ecx rid) -> rax PEND* or 0. Leaf; clobbers rax, rdx.
pending_find proc
    mov eax, ecx
    and eax, g_pmask
    mov rdx, g_pb
    mov rax, [rdx+rax*8]
@@: test rax, rax
    jz done
    cmp [rax].PEND.rid, ecx
    je done
    mov rax, [rax].PEND.hnext
    jmp @B
done:
    ret
pending_find endp

; pending_del(rcx node) - unlinks the entry and recycles it. Leaf; clobbers rax, rdx, r8.
pending_del proc
    mov eax, [rcx].PEND.rid
    and eax, g_pmask
    mov rdx, g_pb
    lea rdx, [rdx+rax*8]
@@: mov rax, [rdx]
    cmp rax, rcx
    je @F
    lea rdx, [rax].PEND.hnext
    jmp @B
@@: mov rax, [rcx].PEND.hnext
    mov [rdx], rax
    mov rax, [rcx].PEND.prev
    mov rdx, [rcx].PEND.next
    test rax, rax
    jz head
    mov [rax].PEND.next, rdx
    jmp @F
head:
    mov g_phead, rdx
@@: test rdx, rdx
    jz tail
    mov [rdx].PEND.prev, rax
    jmp @F
tail:
    mov g_ptail, rax
@@: mov r8, [rcx].PEND.from
    dec [r8].CONN.pend
    mov r8, [rcx].PEND.to
    dec [r8].CONN.pend
    dec g_pcount
    mov rax, g_pfree
    mov [rcx].PEND.hnext, rax
    mov g_pfree, rcx
    ret
pending_del endp

; pending_sweep() - expires entries older than PENDING_TTL with ERR `timeout` to `from`.
; Clobbers volatiles.
pending_sweep proc frame
    ENTRY 0, rbx, rsi, rdi
    mov rsi, g_now
    sub rsi, PENDING_TTL
next:
    mov rcx, g_phead
    test rcx, rcx
    jz done
    cmp [rcx].PEND.at, rsi
    jg done
    mov rbx, [rcx].PEND.from
    mov edi, [rcx].PEND.orig
    call pending_del
    mov rcx, rbx
    mov edx, edi
    lea r8, s_timeout
    mov r9d, TIMEOUT_LEN
    xcall frame_err
    jmp next
done:
    EXIT
pending_sweep endp

; pending_conn_gone(rcx conn) - close (4.3): requests it was handling fail with
; `handler disconnected`; requests it made are forgotten. Clobbers volatiles.
; rbx = conn, rsi = cursor, rdi = next
pending_conn_gone proc frame
    ENTRY 0, rbx, rsi, rdi, r12, r13
    mov rbx, rcx
    mov rsi, g_phead
next:
    cmp [rbx].CONN.pend, 0
    je done
    test rsi, rsi
    jz done
    mov rdi, [rsi].PEND.next
    cmp [rsi].PEND.to, rbx
    je handler
    cmp [rsi].PEND.from, rbx
    jne skip
    mov rcx, rsi
    call pending_del
    jmp skip
handler:
    mov r12, [rsi].PEND.from
    mov r13d, [rsi].PEND.orig
    mov rcx, rsi
    call pending_del
    mov rcx, r12
    mov edx, r13d
    lea r8, s_gone
    mov r9d, GONE_LEN
    xcall frame_err
skip:
    mov rsi, rdi
    jmp next
done:
    EXIT
pending_conn_gone endp

end
