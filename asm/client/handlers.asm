; Topic -> handler table (chained hash, fixed HBUCKETS buckets: clients hold few topics)
include internal.inc

.code

; topic_hash(rcx ptr, rdx len) -> eax FNV-1a. Leaf; clobbers rax, rcx, rdx, r8.
topic_hash proc
    mov eax, 811C9DC5h
    add rdx, rcx
@@: cmp rcx, rdx
    jae done
    movzx r8d, byte ptr [rcx]
    xor eax, r8d
    imul eax, eax, 01000193h
    inc rcx
    jmp @B
done:
    ret
topic_hash endp

; handler_find(rcx client, rdx topic, r8 tlen) -> rax HENT or 0. Clobbers volatiles.
; rbx = entry, rsi = topic, rdi = tlen, r12d = hash
handler_find proc frame
    ENTRY 0, rbx, rsi, rdi, r12
    xor eax, eax
    cmp [rcx].CLIENT.hcount, 0
    je done
    mov rbx, [rcx].CLIENT.htab
    mov rsi, rdx
    mov rdi, r8
    mov rcx, rdx
    mov rdx, r8
    call topic_hash
    mov r12d, eax
    and eax, HBUCKETS - 1
    mov rbx, [rbx+rax*8]
next:
    test rbx, rbx
    jz notfound
    cmp [rbx].HENT.hash, r12d
    jne skip
    cmp [rbx].HENT.tlen, edi
    jne skip
    lea rcx, [rbx + sizeof HENT]
    mov rdx, rsi
    mov r8, rdi
    xcall mem_cmp
    test eax, eax
    jz found
skip:
    mov rbx, [rbx].HENT.hnext
    jmp next
found:
    mov rax, rbx
    EXIT
notfound:
    xor eax, eax
done:
    EXIT
handler_find endp

; handler_set(rcx client, rdx topic, r8 tlen, r9 cb, [ARG5] ctx) -> eax 1 new, 0 replaced.
; Clobbers volatiles.
; rbx = client, rsi = topic, rdi = tlen, r12 = cb, r13 = ctx
handler_set proc frame
    ENTRY 0, rbx, rsi, rdi, r12, r13
    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8
    mov r12, r9
    mov r13, ARGIN(5)
    xcall handler_find
    test rax, rax
    jz fresh
    mov [rax].HENT.cb, r12
    mov [rax].HENT.ctx, r13
    xor eax, eax
    EXIT
fresh:
    lea rcx, [rdi + sizeof HENT]
    xcall mem_alloc
    mov [rax].HENT.cb, r12
    mov [rax].HENT.ctx, r13
    mov [rax].HENT.tlen, edi
    mov r12, rax
    lea rcx, [rax + sizeof HENT]
    mov rdx, rsi
    mov r8, rdi
    xcall mem_copy
    mov rcx, rsi
    mov rdx, rdi
    call topic_hash
    mov [r12].HENT.hash, eax
    and eax, HBUCKETS - 1
    mov rcx, [rbx].CLIENT.htab
    lea rcx, [rcx+rax*8]
    mov rax, [rcx]
    mov [r12].HENT.hnext, rax
    mov [rcx], r12
    inc [rbx].CLIENT.hcount
    mov eax, 1
    EXIT
handler_set endp

; handler_del(rcx client, rdx topic, r8 tlen) -> eax 1 removed, 0 absent. Clobbers volatiles.
; rbx = client, rsi = target entry, rdi = link address
handler_del proc frame
    ENTRY 0, rbx, rsi, rdi
    mov rbx, rcx
    xcall handler_find
    test rax, rax
    jz done
    mov rsi, rax
    mov eax, [rsi].HENT.hash
    and eax, HBUCKETS - 1
    mov rdi, [rbx].CLIENT.htab
    lea rdi, [rdi+rax*8]
@@: cmp [rdi], rsi
    je unlink
    mov rdi, [rdi]
    lea rdi, [rdi].HENT.hnext
    jmp @B
unlink:
    mov rax, [rsi].HENT.hnext
    mov [rdi], rax
    dec [rbx].CLIENT.hcount
    mov rcx, rsi
    xcall mem_free
    mov eax, 1
done:
    EXIT
handler_del endp

; handlers_subscribe(rcx client, rdx cc) - queues SUB for every registered topic.
; Clobbers volatiles.
; rbx = cc, rsi = bucket cursor, rdi = buckets end, r12 = entry
handlers_subscribe proc frame
    ENTRY 0, rbx, rsi, rdi, r12
    mov rbx, rdx
    mov rsi, [rcx].CLIENT.htab
    lea rdi, [rsi + HBUCKETS*8]
bucket:
    cmp rsi, rdi
    jae done
    mov r12, [rsi]
entry:
    test r12, r12
    jz nextb
    mov rcx, rbx
    mov edx, T_SUB
    xor r8d, r8d
    lea r9, [r12 + sizeof HENT]
    mov eax, [r12].HENT.tlen
    mov [rsp+ARG5], rax
    mov qword ptr [rsp+ARG6], 0
    mov qword ptr [rsp+ARG7], 0
    xcall frame_out
    mov r12, [r12].HENT.hnext
    jmp entry
nextb:
    add rsi, 8
    jmp bucket
done:
    EXIT
handlers_subscribe endp

end
