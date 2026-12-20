; What this broker tells others: PEER introductions, interest (SUB counts / UNSUB) to
; links, and CLUSTER adverts to clients (SPEC 4.2, 4.7)
include server.inc

ADVERTISED  equ 3

.data
g_rng       dq 9E3779B97F4A7C15h

.code

; send_peer(rcx conn) - PEER(self, JSON array of every known address). Clobbers volatiles.
; rbx = conn, rsi = known cursor, edi = entries written
send_peer proc frame
    ENTRY 0, rbx, rsi, rdi
    mov rbx, rcx
    mov ecx, T_PEER
    lea rdx, g_self
    mov r8d, g_selflen
    call fb_begin
    mov ecx, '['
    call fb_char
    xor edi, edi
    mov rsi, g_known
next:
    test rsi, rsi
    jz close
    cmp [rsi].KNOWN.gone, 0
    jne skip
    test edi, edi
    jz @F
    mov ecx, ','
    call fb_char
@@: inc edi
    lea rcx, [rsi].KNOWN.address
    mov edx, [rsi].KNOWN.alen
    call fb_json_str
skip:
    mov rsi, [rsi].KNOWN.next
    jmp next
close:
    mov ecx, ']'
    call fb_char
    call fb_end
    mov r8, rdx
    mov rdx, rax
    mov rcx, rbx
    xcall conn_out
    EXIT
send_peer endp

; cluster_interest(rcx topic, edx local) - SUB with the count (or UNSUB at 0) to every
; registered link. Clobbers volatiles.
; rbx = known cursor, rsi = frame, rdi = frame length
cluster_interest proc frame
    ENTRY 32, rbx, rsi, rdi
    mov ebx, edx
    lea rdx, [rcx+sizeof TOPIC]
    mov r8d, [rcx].TOPIC.tlen
    mov ecx, T_UNSUB
    test ebx, ebx
    jle @F
    mov ecx, T_SUB
@@: call fb_begin
    test ebx, ebx
    jle built
    lea rcx, [rsp+LOC]
    mov edx, ebx
    call fmt_u64
    lea rcx, [rsp+LOC]
    mov rdx, rax
    call fb_add
built:
    call fb_end
    mov rsi, rax
    mov rdi, rdx
    mov rbx, g_known
next:
    test rbx, rbx
    jz done
    mov rcx, [rbx].KNOWN.link
    test rcx, rcx
    jz @F
    mov rdx, rsi
    mov r8, rdi
    xcall conn_out
@@: mov rbx, [rbx].KNOWN.next
    jmp next
done:
    EXIT
cluster_interest endp

; send_sub(rcx conn, rdx topic, r8d count) - SUB(topic, count) to one link (registration).
; Clobbers volatiles.
send_sub proc frame
    ENTRY 32, rbx, rsi
    mov rbx, rcx
    mov esi, r8d
    lea rdx, [rdx+sizeof TOPIC]
    mov r8d, [rdx-sizeof TOPIC].TOPIC.tlen
    mov ecx, T_SUB
    call fb_begin
    lea rcx, [rsp+LOC]
    mov edx, esi
    call fmt_u64
    lea rcx, [rsp+LOC]
    mov rdx, rax
    call fb_add
    call fb_end
    mov r8, rdx
    mov rdx, rax
    mov rcx, rbx
    xcall conn_out
    EXIT
send_sub endp

; rng() -> rax pseudo-random (xorshift64; only breaks ties between equally loaded links).
; Leaf; clobbers rax, rcx.
rng proc
    mov rax, g_rng
    mov rcx, rax
    shl rcx, 13
    xor rax, rcx
    mov rcx, rax
    shr rcx, 7
    xor rax, rcx
    mov rcx, rax
    shl rcx, 17
    xor rax, rcx
    mov g_rng, rax
    ret
rng endp

; build_advert() -> rax frame, rdx length: CLUSTER with up to 3 registered links of the
; lowest reported load, ties broken at random. Clobbers volatiles.
; rbx = cursor, rsi = best, edi = ties, r12/r13 = already chosen, r14d = round
build_advert proc frame
    ENTRY 0, rbx, rsi, rdi, r12, r13, r14
    mov ecx, T_CLUSTER
    xor edx, edx
    xor r8d, r8d
    call fb_begin
    mov ecx, '['
    call fb_char
    xor r12d, r12d
    xor r13d, r13d
    xor r14d, r14d
round:
    cmp r14d, ADVERTISED
    jae close
    xor esi, esi
    xor edi, edi
    mov rbx, g_known
scan:
    test rbx, rbx
    jz picked
    mov rcx, [rbx].KNOWN.link
    test rcx, rcx
    jz skip
    cmp rbx, r12
    je skip
    cmp rbx, r13
    je skip
    test rsi, rsi
    jz better
    mov rax, [rsi].KNOWN.link
    movsd xmm0, [rcx].CONN.load
    comisd xmm0, [rax].CONN.load
    jb better
    ja skip
    ; equal load: replace with probability 1/ties, a uniform pick among the tied
    inc edi
    call rng
    xor edx, edx
    mov ecx, edi
    div rcx
    test rdx, rdx
    jnz skip
    mov rsi, rbx
    jmp skip
better:
    mov rsi, rbx
    mov edi, 1
skip:
    mov rbx, [rbx].KNOWN.next
    jmp scan
picked:
    test rsi, rsi
    jz close
    test r14d, r14d
    jz @F
    mov ecx, ','
    call fb_char
@@: lea rcx, [rsi].KNOWN.address
    mov edx, [rsi].KNOWN.alen
    call fb_json_str
    test r12, r12
    jnz @F
    mov r12, rsi
    jmp next_round
@@: mov r13, rsi
next_round:
    inc r14d
    jmp round
close:
    mov ecx, ']'
    call fb_char
    call fb_end
    EXIT
build_advert endp

; cluster_welcome(rcx conn) - CLUSTER to a client that just became ready. Clobbers volatiles.
cluster_welcome proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    call build_advert
    mov r8, rdx
    mov rdx, rax
    mov rcx, rbx
    xcall conn_out
    EXIT
cluster_welcome endp

; changed() - the link set changed: CLUSTER to every client. Clobbers volatiles.
; rbx = cursor, rsi = frame, rdi = length
changed proc frame
    ENTRY 0, rbx, rsi, rdi
    call build_advert
    mov rsi, rax
    mov rdi, rdx
    mov rbx, g_conns
next:
    test rbx, rbx
    jz done
    CLIENT_TEST rbx
    jne skip
    mov rcx, rbx
    mov rdx, rsi
    mov r8, rdi
    xcall conn_out
skip:
    mov rbx, [rbx].CONN.anext
    jmp next
done:
    EXIT
changed endp

end
