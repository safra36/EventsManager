; Topic table (SPEC 4.2, 4.4): topic -> subscriber list, local count, round-robin cursor.
; A chained hash table keyed by FNV-1a of the topic bytes; entries are deleted as soon as
; their list is empty, so a TOPIC* held in a conn's topic array is always live.
include server.inc

.data
g_tb        dq 0                ; bucket array (TOPIC*)
g_tmask     dd 0
g_tcount    dd 0

.code

; topics_init() - allocates the bucket array. Clobbers volatiles.
topics_init proc frame
    ENTRY 0
    mov g_tmask, 1023
    mov ecx, 1024 * 8
    xcall mem_zalloc
    mov g_tb, rax
    EXIT
topics_init endp

; fnv(rcx bytes, rdx len) -> eax hash. Leaf; clobbers rcx, rdx, r8.
fnv proc
    mov eax, 2166136261
    add rdx, rcx
@@: cmp rcx, rdx
    jae done
    movzx r8d, byte ptr [rcx]
    xor eax, r8d
    imul eax, eax, 16777619
    inc rcx
    jmp @B
done:
    ret
fnv endp

; topic_interest(rcx topic, edx local) - interest(): tell every link the new local count
; (SUB count / UNSUB at 0). Sent on every change, not only 0 <-> 1. Clobbers volatiles.
topic_interest proc
    cmp g_cluster, 0
    jne cluster_interest
    ret
topic_interest endp

; topics_send_local(rcx link) - SUB(topic, local) for every topic with local > 0, to a link
; that just registered. Clobbers volatiles.
; rbx = link, esi = bucket, rdi = entry
topics_send_local proc frame
    ENTRY 0, rbx, rsi, rdi
    mov rbx, rcx
    xor esi, esi
bucket:
    cmp esi, g_tmask
    ja done
    mov rax, g_tb
    mov rdi, [rax+rsi*8]
entry:
    test rdi, rdi
    jz next_bucket
    mov r8d, [rdi].TOPIC.nlocal
    test r8d, r8d
    jle @F
    mov rcx, rbx
    mov rdx, rdi
    xcall send_sub
@@: mov rdi, [rdi].TOPIC.hnext
    jmp entry
next_bucket:
    inc esi
    jmp bucket
done:
    EXIT
topics_send_local endp

; topic_find(rcx name, rdx len) -> rax TOPIC* or 0. Clobbers volatiles.
; rbx = name, rsi = len, edi = hash, r12 = cursor
topic_find proc frame
    ENTRY 0, rbx, rsi, rdi, r12
    mov rbx, rcx
    mov rsi, rdx
    xcall fnv
    mov edi, eax
    and eax, g_tmask
    mov rcx, g_tb
    mov r12, [rcx+rax*8]
next:
    test r12, r12
    jz done
    cmp [r12].TOPIC.hash, edi
    jne skip
    cmp [r12].TOPIC.tlen, esi
    jne skip
    lea rcx, [r12+sizeof TOPIC]
    mov rdx, rbx
    mov r8, rsi
    call mem_cmp
    test eax, eax
    jz done
skip:
    mov r12, [r12].TOPIC.hnext
    jmp next
done:
    mov rax, r12
    EXIT
topic_find endp

; topic_create(rcx name, rdx len) -> rax new TOPIC*. Doubles the buckets when the load
; factor would pass 1. Clobbers volatiles.
; rbx = name, rsi = len, rdi = topic
topic_create proc frame
    ENTRY 0, rbx, rsi, rdi, r12, r13, r14
    mov rbx, rcx
    mov rsi, rdx
    lea rcx, [rdx+sizeof TOPIC]
    xcall mem_zalloc
    mov rdi, rax
    mov [rdi].TOPIC.tlen, esi
    lea rcx, [rdi+sizeof TOPIC]
    mov rdx, rbx
    mov r8, rsi
    call mem_copy
    mov rcx, rbx
    mov rdx, rsi
    call fnv
    mov [rdi].TOPIC.hash, eax
    inc g_tcount
    mov eax, g_tcount
    cmp eax, g_tmask
    jbe insert
    ; rehash: r12 = old buckets, r13d = old size, r14 = new mask
    mov r12, g_tb
    mov r13d, g_tmask
    inc r13d
    lea r14d, [r13*2-1]
    mov ecx, r13d
    shl ecx, 4
    xcall mem_zalloc
    mov g_tb, rax
    mov g_tmask, r14d
    xor ecx, ecx
move_bucket:
    cmp ecx, r13d
    jae moved
    mov rdx, [r12+rcx*8]
move_entry:
    test rdx, rdx
    jz @F
    mov r8, [rdx].TOPIC.hnext
    mov eax, [rdx].TOPIC.hash
    and eax, r14d
    mov r9, g_tb
    mov r10, [r9+rax*8]
    mov [rdx].TOPIC.hnext, r10
    mov [r9+rax*8], rdx
    mov rdx, r8
    jmp move_entry
@@: inc ecx
    jmp move_bucket
moved:
    mov rcx, r12
    xcall mem_free
insert:
    mov eax, [rdi].TOPIC.hash
    and eax, g_tmask
    mov rcx, g_tb
    mov rdx, [rcx+rax*8]
    mov [rdi].TOPIC.hnext, rdx
    mov [rcx+rax*8], rdi
    mov rax, rdi
    EXIT
topic_create endp

; topic_delete(rcx topic) - unlinks and frees an entry whose list is empty. Clobbers volatiles.
topic_delete proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    mov eax, [rbx].TOPIC.hash
    and eax, g_tmask
    mov rcx, g_tb
    lea rdx, [rcx+rax*8]
@@: mov rax, [rdx]
    cmp rax, rbx
    je found
    lea rdx, [rax].TOPIC.hnext
    jmp @B
found:
    mov rax, [rbx].TOPIC.hnext
    mov [rdx], rax
    dec g_tcount
    mov rcx, [rbx].TOPIC.subs
    xcall mem_free
    mov rcx, rbx
    xcall mem_free
    EXIT
topic_delete endp

; sub_index(rcx topic, rdx conn) -> rax index in subs, or -1. Leaf; clobbers rax, r8, r9.
sub_index proc
    mov r8, [rcx].TOPIC.subs
    mov r9d, [rcx].TOPIC.nsubs
    xor eax, eax
@@: cmp eax, r9d
    jae none
    cmp [r8].SUBENT.conn, rdx
    je done
    add r8, sizeof SUBENT
    inc eax
    jmp @B
none:
    mov rax, -1
done:
    ret
sub_index endp

; topics_sub(rcx conn, rdx name, r8 len, r9d weight) - SUB (4.2). Clobbers volatiles.
; rbx = conn, rsi = topic, edi = weight
topics_sub proc frame
    ENTRY 0, rbx, rsi, rdi, r12, r13
    mov rbx, rcx
    mov edi, r9d
    mov r12, rdx
    mov r13, r8
    mov rcx, rdx
    mov rdx, r8
    xcall topic_find
    test rax, rax
    jnz have
    mov rcx, r12
    mov rdx, r13
    xcall topic_create
have:
    mov rsi, rax
    mov rcx, rsi
    mov rdx, rbx
    call sub_index
    test rax, rax
    js add_sub
    ; already subscribed: a link may update the handler count it reported
    test [rbx].CONN.flags, F_LINK
    jz done
    mov rcx, [rsi].TOPIC.subs
    shl rax, 4
    mov [rcx+rax].SUBENT.weight, edi
    jmp done
add_sub:
    mov eax, [rsi].TOPIC.nsubs
    cmp eax, [rsi].TOPIC.csubs
    jb @F
    lea eax, [rax*2+4]
    mov [rsi].TOPIC.csubs, eax
    mov rcx, [rsi].TOPIC.subs
    mov edx, eax
    shl rdx, 4
    xcall mem_realloc
    mov [rsi].TOPIC.subs, rax
@@: mov eax, [rsi].TOPIC.nsubs
    shl rax, 4
    add rax, [rsi].TOPIC.subs
    mov [rax].SUBENT.conn, rbx
    mov [rax].SUBENT.weight, edi
    mov [rax].SUBENT.credit, 0
    inc [rsi].TOPIC.nsubs
    mov eax, [rbx].CONN.ntopics
    cmp eax, [rbx].CONN.ctopics
    jb @F
    lea eax, [rax*2+4]
    mov [rbx].CONN.ctopics, eax
    mov rcx, [rbx].CONN.topics
    lea edx, [rax*8]
    xcall mem_realloc
    mov [rbx].CONN.topics, rax
@@: mov eax, [rbx].CONN.ntopics
    mov rcx, [rbx].CONN.topics
    mov [rcx+rax*8], rsi
    inc [rbx].CONN.ntopics
    test [rbx].CONN.flags, F_LINK
    jnz done
    inc [rsi].TOPIC.nlocal
    mov rcx, rsi
    mov edx, [rsi].TOPIC.nlocal
    call topic_interest
done:
    EXIT
topics_sub endp

; topic_remove(rcx conn, rdx topic) - UNSUB/close (4.2); deletes the topic when its list
; empties. Order of the list is kept: round-robin walks it. Clobbers volatiles.
; rbx = conn, rsi = topic
topic_remove proc frame
    ENTRY 0, rbx, rsi
    mov rbx, rcx
    mov rsi, rdx
    mov rcx, rdx
    mov rdx, rbx
    call sub_index
    test rax, rax
    js done
    dec [rsi].TOPIC.nsubs
    mov r8d, [rsi].TOPIC.nsubs
    sub r8, rax
    shl r8, 4
    shl rax, 4
    add rax, [rsi].TOPIC.subs
    mov rcx, rax
    lea rdx, [rax+sizeof SUBENT]
    call mem_copy
    ; the conn's own topic array is unordered: swap the last entry into the hole
    mov rcx, [rbx].CONN.topics
    mov edx, [rbx].CONN.ntopics
    dec edx
    mov [rbx].CONN.ntopics, edx
    mov r8, [rcx+rdx*8]
    xor eax, eax
@@: cmp [rcx+rax*8], rsi
    je @F
    inc eax
    jmp @B
@@: mov [rcx+rax*8], r8
    test [rbx].CONN.flags, F_LINK or F_RELEASED
    jnz empty
    dec [rsi].TOPIC.nlocal
    mov rcx, rsi
    mov edx, [rsi].TOPIC.nlocal
    call topic_interest
empty:
    cmp [rsi].TOPIC.nsubs, 0
    jne done
    mov rcx, rsi
    xcall topic_delete
done:
    EXIT
topic_remove endp

; topics_unsub(rcx conn, rdx name, r8 len). Clobbers volatiles.
topics_unsub proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    mov rcx, rdx
    mov rdx, r8
    xcall topic_find
    test rax, rax
    jz done
    mov rcx, rbx
    mov rdx, rax
    xcall topic_remove
done:
    EXIT
topics_unsub endp

; topics_drop_all(rcx conn) - unsubscribes every topic (close). Clobbers volatiles.
topics_drop_all proc frame
    ENTRY 0, rbx
    mov rbx, rcx
@@: mov eax, [rbx].CONN.ntopics
    test eax, eax
    jz done
    mov rcx, [rbx].CONN.topics
    mov rdx, [rcx+rax*8-8]
    mov rcx, rbx
    xcall topic_remove
    jmp @B
done:
    EXIT
topics_drop_all endp

; topics_release(rcx conn) - drain release (4.6): withdraw this conn's local interest but
; stay subscribed, so traffic already on its way still arrives. Clobbers volatiles.
; rbx = conn, esi = index
topics_release proc frame
    ENTRY 0, rbx, rsi
    mov rbx, rcx
    or [rbx].CONN.flags, F_RELEASED
    xor esi, esi
@@: cmp esi, [rbx].CONN.ntopics
    jae done
    mov rax, [rbx].CONN.topics
    mov rcx, [rax+rsi*8]
    dec [rcx].TOPIC.nlocal
    mov edx, [rcx].TOPIC.nlocal
    call topic_interest
    inc esi
    jmp @B
done:
    EXIT
topics_release endp

; rank_of(rcx conn) -> eax 1 link, 2 draining client, 0 client. Leaf.
rank_of proc
    mov eax, 1
    test [rcx].CONN.flags, F_LINK
    jnz @F
    xor eax, eax
    test [rcx].CONN.flags, F_DRAINING
    jz @F
    mov eax, 2
@@: ret
rank_of endp

; topics_pick(rcx topic, rdx sender, r8d rank) -> rax conn or 0 (4.4). Never the sender.
; Ranks 0/2: shared round-robin cursor. Rank 1: smooth weighted round-robin over links.
; Leaf; clobbers rax, rcx, rdx, r8-r11.
topics_pick proc
    cmp r8d, 1
    je weighted
    mov r9, rcx
    mov r10d, [r9].TOPIC.nsubs
    test r10d, r10d
    jz none
    mov r11d, r10d
scan:
    mov eax, [r9].TOPIC.rr
    inc eax
    cmp eax, r10d
    jb @F
    xor eax, eax
@@: mov [r9].TOPIC.rr, eax
    shl rax, 4
    add rax, [r9].TOPIC.subs
    mov rcx, [rax].SUBENT.conn
    cmp rcx, rdx
    je skip
    mov eax, 1
    test [rcx].CONN.flags, F_LINK
    jnz @F
    xor eax, eax
    test [rcx].CONN.flags, F_DRAINING
    jz @F
    mov eax, 2
@@: cmp eax, r8d
    jne skip
    mov rax, rcx
    ret
skip:
    dec r11d
    jnz scan
none:
    xor eax, eax
    ret
weighted:
    ; r9 = entry cursor, r10d = remaining, r11 = best entry, r8d = best credit, eax = total
    mov r9, [rcx].TOPIC.subs
    mov r10d, [rcx].TOPIC.nsubs
    xor r11d, r11d
    mov r8d, 80000000h
    xor eax, eax
w_next:
    test r10d, r10d
    jz w_done
    mov rcx, [r9].SUBENT.conn
    cmp rcx, rdx
    je w_skip
    test [rcx].CONN.flags, F_LINK
    jz w_skip
    mov ecx, [r9].SUBENT.weight
    add eax, ecx
    add ecx, [r9].SUBENT.credit
    mov [r9].SUBENT.credit, ecx
    cmp ecx, r8d
    jle w_skip
    mov r8d, ecx
    mov r11, r9
w_skip:
    add r9, sizeof SUBENT
    dec r10d
    jmp w_next
w_done:
    test r11, r11
    jz none
    sub [r11].SUBENT.credit, eax
    mov rax, [r11].SUBENT.conn
    ret
topics_pick endp

; topics_covered(rcx conn) -> eax 1 if every topic of conn has another subscriber that is
; a link or a non-draining client (4.6). Leaf; clobbers rax, rdx, r8-r11.
topics_covered proc
    xor r8d, r8d
t_next:
    cmp r8d, [rcx].CONN.ntopics
    jae yes
    mov rax, [rcx].CONN.topics
    mov r9, [rax+r8*8]
    mov r10, [r9].TOPIC.subs
    mov r11d, [r9].TOPIC.nsubs
s_next:
    test r11d, r11d
    jz no
    mov rdx, [r10].SUBENT.conn
    add r10, sizeof SUBENT
    dec r11d
    cmp rdx, rcx
    je s_next
    test [rdx].CONN.flags, F_LINK
    jnz covered
    test [rdx].CONN.flags, F_DRAINING
    jnz s_next
covered:
    inc r8d
    jmp t_next
yes:
    mov eax, 1
    ret
no:
    xor eax, eax
    ret
topics_covered endp

end
