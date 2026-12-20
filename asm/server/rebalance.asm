; Load measurement and client shedding (SPEC 4.7 tick/shed), mirroring rebalance.js
include server.inc

.data
g_last_frames dq 0
g_last_bytes dq 0
c_1e3       real8 1000.0
c_1e6       real8 1000000.0
c_one       real8 1.0
c_hyst      real8 1.2

.code

; units(rcx frames, rdx bytes) -> xmm0 = frames/secs/1000 + bytes/secs/1e6 with
; secs = interval / 1000. Leaf; clobbers xmm0-xmm2.
units proc
    cvtsi2sd xmm0, rcx
    cvtsi2sd xmm1, rdx
    cvtsi2sd xmm2, g_interval
    divsd xmm2, c_1e3
    divsd xmm0, xmm2
    divsd xmm0, c_1e3
    divsd xmm1, xmm2
    divsd xmm1, c_1e6
    addsd xmm0, xmm1
    ret
units endp

; tick() - every interval: measure loads, report LOAD to links, shed. Clobbers volatiles.
; rbx = cursor, esi = clients, xmm6 = mine (saved: nonvolatile)
tick proc frame
    ENTRY 16, rbx, rsi, rdi
    movdqu [rsp+LOC], xmm6
    xor esi, esi
    mov rbx, g_conns
count:
    test rbx, rbx
    jz counted
    CLIENT_TEST rbx
    jne c_skip
    inc esi
    ; a client's own load: 1 + its traffic in and out since the last tick
    mov rcx, [rbx].CONN.frames_in
    add rcx, [rbx].CONN.frames_out
    mov rdx, [rbx].CONN.bytes_in
    add rdx, [rbx].CONN.bytes_out
    mov r8, rcx
    mov r9, rdx
    sub rcx, [rbx].CONN.lframes
    sub rdx, [rbx].CONN.lbytes
    mov [rbx].CONN.lframes, r8
    mov [rbx].CONN.lbytes, r9
    call units
    addsd xmm0, c_one
    movsd [rbx].CONN.load, xmm0
c_skip:
    mov rbx, [rbx].CONN.anext
    jmp count
counted:
    mov rcx, g_frames
    mov rdx, g_bytes
    mov r8, rcx
    mov r9, rdx
    sub rcx, g_last_frames
    sub rdx, g_last_bytes
    mov g_last_frames, r8
    mov g_last_bytes, r9
    call units
    cvtsi2sd xmm1, rsi
    addsd xmm0, xmm1
    divsd xmm0, g_capacity
    movapd xmm6, xmm0
    ; LOAD [mine, capacity] to every link
    mov ecx, T_LOAD
    xor edx, edx
    xor r8d, r8d
    call fb_begin
    mov ecx, '['
    call fb_char
    movapd xmm0, xmm6
    call fb_double
    mov ecx, ','
    call fb_char
    movsd xmm0, g_capacity
    call fb_double
    mov ecx, ']'
    call fb_char
    call fb_end
    mov rdi, rdx
    mov rsi, rax                ; esi (client count) is re-derived by shed
    mov rbx, g_known
l_next:
    test rbx, rbx
    jz sent
    mov rcx, [rbx].KNOWN.link
    test rcx, rcx
    jz @F
    mov rdx, rsi
    mov r8, rdi
    xcall conn_out
@@: mov rbx, [rbx].KNOWN.next
    jmp l_next
sent:
    cmp g_rebalance, 0
    je done
    movapd xmm0, xmm6
    call shed
done:
    movdqu xmm6, [rsp+LOC]
    EXIT
tick endp

; shed(xmm0 mine) - redirects up to max(1, clients/100) clients, oldest first, to the
; least loaded link, but only while unbalanced and only if a move doesn't just flip the
; imbalance. Clobbers volatiles.
; rbx = cursor, rsi = target conn, edi = moved, r12d = n, r13 = settled, r14 = frame,
; r15 = frame length, xmm6 = mine, xmm7 = 1/capacity (both saved)
shed proc frame
    ENTRY 32, rbx, rsi, rdi, r12, r13, r14, r15
    movdqu [rsp+LOC], xmm6
    movdqu [rsp+LOC+16], xmm7
    movapd xmm6, xmm0
    movsd xmm7, c_one
    divsd xmm7, g_capacity
    xor esi, esi
    mov rbx, g_known
t_next:
    test rbx, rbx
    jz t_done
    mov rax, [rbx].KNOWN.link
    test rax, rax
    jz t_skip
    test [rax].CONN.flags, F_HASLOAD
    jz t_skip
    test rsi, rsi
    jz t_take
    movsd xmm0, [rax].CONN.load
    comisd xmm0, [rsi].CONN.load
    jae t_skip
t_take:
    mov rsi, rax
t_skip:
    mov rbx, [rbx].KNOWN.next
    jmp t_next
t_done:
    test rsi, rsi
    jz done
    ; n = max(1, floor(clients / 100))
    xor ecx, ecx
    mov rbx, g_conns
@@: test rbx, rbx
    jz @F
    CLIENT_TEST rbx
    jne c_skip
    inc ecx
c_skip:
    mov rbx, [rbx].CONN.anext
    jmp @B
@@: mov eax, ecx
    xor edx, edx
    mov ecx, 100
    div ecx
    mov ecx, 1
    test eax, eax
    cmovz eax, ecx
    mov r12d, eax
    ; newly arrived clients stay put while their measured load settles
    mov rax, g_interval
    imul rax, rax, 10
    mov r13, g_now
    sub r13, rax
    mov rax, [rsi].CONN.peer
    lea rdx, [rax].KNOWN.address
    mov r8d, [rax].KNOWN.alen
    mov ecx, T_REDIRECT
    call fb_begin
    call fb_end
    mov r14, rax
    mov r15, rdx
    xor edi, edi
    mov rbx, g_conns
next:
    test rbx, rbx
    jz done
    cmp edi, r12d
    je done
    ; unbalanced: mine > target.load * 1.2 + 1 / capacity
    movsd xmm0, [rsi].CONN.load
    mulsd xmm0, c_hyst
    addsd xmm0, xmm7
    comisd xmm6, xmm0
    jbe done
    CLIENT_TEST rbx
    jne skip
    test [rbx].CONN.flags, F_DRAINING or F_REDIRECTED
    jnz skip
    cmp [rbx].CONN.since, r13
    jg skip
    ; after = mine - c.load / capacity; there = target.load + c.load / target.capacity
    movsd xmm1, [rbx].CONN.load
    mulsd xmm1, xmm7
    movapd xmm2, xmm6
    subsd xmm2, xmm1
    movsd xmm3, [rbx].CONN.load
    divsd xmm3, [rsi].CONN.capacity
    addsd xmm3, [rsi].CONN.load
    comisd xmm3, xmm2
    jae skip
    or [rbx].CONN.flags, F_REDIRECTED
    movapd xmm6, xmm2
    ; counted as arrived until the target's next LOAD, so one tick can't overshoot
    movsd [rsi].CONN.load, xmm3
    inc edi
    mov rcx, rbx
    mov rdx, r14
    mov r8, r15
    xcall conn_out
skip:
    mov rbx, [rbx].CONN.anext
    jmp next
done:
    movdqu xmm6, [rsp+LOC]
    movdqu xmm7, [rsp+LOC+16]
    EXIT
shed endp

end
