; Per-publisher sliding-window duplicate filter (SPEC 5; IPsec anti-replay style). During a
; redirect a subscriber can receive the same PUB via two brokers, in any order.
include internal.inc

.code

; dedup_seen(rcx client, rdx publisher id ptr (8 bytes), r8d seq) -> eax 1 duplicate, 0 new.
; Clobbers volatiles.
; rbx = client, rsi = seq, rdi = PREC, r12 = publisher id
dedup_seen proc frame
    ENTRY 16, rbx, rsi, rdi, r12
    mov rbx, rcx
    mov esi, r8d
    mov r12, [rdx]
    ; runs of messages from one publisher skip the lookup
    mov rdi, [rbx].CLIENT.dlast
    test rdi, rdi
    jz lookup
    cmp [rdi].PREC.pid, r12
    je have
lookup:
    mov rax, r12
    shr rax, 32
    xor eax, r12d
    mov ecx, eax
    shr ecx, 16
    xor eax, ecx
    and eax, DBUCKETS - 1
    mov rcx, [rbx].CLIENT.dtab
    lea rcx, [rcx+rax*8]
    mov rdi, [rcx]
@@: test rdi, rdi
    jz create
    cmp [rdi].PREC.pid, r12
    je found
    mov rdi, [rdi].PREC.hnext
    jmp @B
create:
    mov [rsp+LOC], rcx
    mov ecx, sizeof PREC
    xcall mem_zalloc
    mov rdi, rax
    mov rcx, [rsp+LOC]
    mov rax, [rcx]
    mov [rdi].PREC.hnext, rax
    mov [rcx], rdi
    mov [rdi].PREC.pid, r12
    mov [rdi].PREC.top, esi
    mov [rdi].PREC.hit, 1
    mov [rdi].PREC.fresh, 1
found:
    mov [rbx].CLIENT.dlast, rdi
have:
    mov eax, esi
    and eax, DEDUP_WIN - 1
    cmp [rdi].PREC.fresh, 0
    je known
    mov [rdi].PREC.fresh, 0
    bts dword ptr [rdi].PREC.bits, eax
    xor eax, eax
    EXIT
known:
    mov [rdi].PREC.hit, 1
    mov ecx, esi
    sub ecx, [rdi].PREC.top
    jz isdup
    js older
    ; newer: forget the slots the window slides over
    cmp ecx, DEDUP_WIN
    jb partial
    lea rdx, [rdi].PREC.bits
    xor eax, eax
    mov r8d, DEDUP_WIN / 64
@@: mov [rdx], rax
    add rdx, 8
    dec r8d
    jnz @B
    jmp newtop
partial:
    mov edx, [rdi].PREC.top
@@: inc edx
    mov eax, edx
    and eax, DEDUP_WIN - 1
    btr dword ptr [rdi].PREC.bits, eax
    dec ecx
    jnz @B
newtop:
    mov [rdi].PREC.top, esi
    mov eax, esi
    and eax, DEDUP_WIN - 1
    bts dword ptr [rdi].PREC.bits, eax
    xor eax, eax
    EXIT
older:
    ; older than the window: its first copy can only have arrived long ago
    neg ecx
    cmp ecx, DEDUP_WIN
    jae isdup
    bts dword ptr [rdi].PREC.bits, eax
    jc isdup
    xor eax, eax
    EXIT
isdup:
    inc [rbx].CLIENT.ndups
    mov eax, 1
    EXIT
dedup_seen endp

; dedup_sweep_cb(rcx client) - timer every DEDUP_IDLE: forgets publishers not seen since the
; previous sweep. Clobbers volatiles.
; rbx = client, rsi = bucket cursor, rdi = link address, r12 = entry
dedup_sweep_cb proc frame
    ENTRY 0, rbx, rsi, rdi, r12
    mov rbx, rcx
    xor esi, esi
bucket:
    cmp esi, DBUCKETS
    jae rearm
    mov rdi, [rbx].CLIENT.dtab
    lea rdi, [rdi+rsi*8]
entry:
    mov r12, [rdi]
    test r12, r12
    jz nextb
    cmp [r12].PREC.hit, 0
    je forget
    mov [r12].PREC.hit, 0
    lea rdi, [r12].PREC.hnext
    jmp entry
forget:
    mov rax, [r12].PREC.hnext
    mov [rdi], rax
    cmp [rbx].CLIENT.dlast, r12
    jne @F
    mov [rbx].CLIENT.dlast, 0
@@: mov rcx, r12
    xcall mem_free
    jmp entry
nextb:
    inc esi
    jmp bucket
rearm:
    cmp [rbx].CLIENT.closed, 0
    jne done
    lea rcx, [rbx].CLIENT.dtimer
    mov edx, DEDUP_IDLE
    lea r8, dedup_sweep_cb
    mov r9, rbx
    call bus_timer_start
done:
    EXIT
dedup_sweep_cb endp

end
