; Noise transport for client connections (SPEC 3): responder handshake, then record
; sealing/opening through the conn's tx_hook/rx_hook. Crypto lives in asm/crypto (crypto.lib).
;
; Accept: rx_hook = hs_rx, no tx_hook, a 10 s deadline, not ready. hs_rx waits for
; hello || u16be len || m1, answers m2 raw (conn_out_raw), splits, installs rec_rx/rec_tx,
; marks the conn ready and decrypts any records that arrived with m1.
include server.inc
include crypto.inc

HANDSHAKE_TIMEOUT equ 10000
PROLOGUE_LEN equ 15             ; "eventsmanager/1"

; Transport keys of one connection (CONN.session)
NSESS struct
    send        db CR_NOISE_CS_SIZE dup(?)
    recv        db CR_NOISE_CS_SIZE dup(?)
NSESS ends

.data
g_noise     dd 0                ; 1 = Noise mode (BUS_PSK set)
g_has_cpsk  dd 0                ; 1 = BUS_CLUSTER_PSK set: `@broker` may connect
s_prologue  db "eventsmanager/1"
s_broker    db "@broker"
BROKER_LEN  equ $ - s_broker

.data?
g_psk       db 32 dup(?)
g_cpsk      db 32 dup(?)
g_payload   db CR_HS_MSG_MAX dup(?) ; m1 payload sink (brokers send none)

.code

; noise_accept(rcx conn) - starts the responder handshake on a new conn. Clobbers volatiles.
noise_accept proc frame
    ENTRY 0
    lea rax, hs_rx
    mov [rcx].CONN.rx_hook, rax
    mov rdx, g_now
    add rdx, HANDSHAKE_TIMEOUT
    call timer_set
    EXIT
noise_accept endp

; noise_free(rcx session or hs) - wipes and frees transport keys or an initiator handshake
; state (both are allocated with sizeof NSESS). Clobbers volatiles.
noise_free proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    mov edx, sizeof NSESS
    xcall cr_wipe
    mov rcx, rbx
    xcall mem_free
    EXIT
noise_free endp

; Locals of hs_rx: the handshake state and ephemeral key live on the stack only for the
; duration of the call and are wiped before it returns.
HS_STATE    equ LOC
HS_EPRIV    equ LOC + CR_NOISE_HS_SIZE
HS_SECRETS  equ CR_NOISE_HS_SIZE + 32
HS_PRO      equ LOC + HS_SECRETS
HS_M2       equ HS_PRO + 272

; hs_rx(rcx conn) -> eax 0 (wait or done), nonzero = close. rx_hook during the handshake.
; rbx = conn, rsi = rbuf data, rdi = idLen, r12 = m1 length, r13 = key, r14 = bytes used
hs_rx proc frame
    ENTRY HS_SECRETS + 272 + 64, rbx, rsi, rdi, r12, r13, r14
    mov rbx, rcx
    mov rsi, [rbx].CONN.rbuf.data
    mov r8, [rbx].CONN.rbuf.len
    test r8, r8
    jz wait_more
    movzx edi, byte ptr [rsi]
    lea rax, [rdi+3]
    cmp r8, rax
    jb wait_more
    movzx r12d, word ptr [rsi+rdi+1]
    rol r12w, 8
    cmp r12d, CR_HS_MSG_MAX
    ja reject
    lea r14, [rax+r12]
    cmp r8, r14
    jb wait_more
    ; `@broker` uses the separate cluster key, so a client key holder can't pose as a broker
    lea r13, g_psk
    cmp edi, BROKER_LEN
    jne keyed
    lea rcx, [rsi+1]
    lea rdx, s_broker
    mov r8d, BROKER_LEN
    call mem_cmp
    test eax, eax
    jnz keyed
    cmp g_has_cpsk, 0
    je reject
    lea r13, g_cpsk
    ; a broker is a link from the start: no welcome, never counted as a client
    or [rbx].CONN.flags, F_BROKER or F_LINK
    mov rcx, rbx
    call conn_uncount
keyed:
    lea rcx, [rsp+HS_PRO]
    lea rdx, s_prologue
    mov r8d, PROLOGUE_LEN
    call mem_copy
    lea rcx, [rsp+HS_PRO+PROLOGUE_LEN]
    mov rdx, rsi
    lea r8, [rdi+1]
    call mem_copy
    lea rcx, [rsp+HS_EPRIV]
    mov edx, 32
    xcall cr_random
    test eax, eax
    jnz fail
    lea rcx, [rsp+HS_STATE]
    mov rdx, r13
    lea r8, [rsp+HS_PRO]
    lea r9, [rdi+PROLOGUE_LEN+1]
    lea rax, [rsp+HS_EPRIV]
    mov [rsp+ARG5], rax
    xcall cr_noise_init
    lea rcx, [rsp+HS_STATE]
    lea rdx, [rsi+rdi+3]
    mov r8, r12
    lea r9, g_payload
    xcall cr_noise_read_m1
    test rax, rax
    js fail
    lea rcx, [rsp+HS_STATE]
    xor edx, edx
    xor r8d, r8d
    lea r9, [rsp+HS_M2+2]
    xcall cr_noise_write_m2
    test rax, rax
    js fail
    mov byte ptr [rsp+HS_M2], 0
    mov byte ptr [rsp+HS_M2+1], CR_HS_MSG_LEN
    mov ecx, sizeof NSESS
    xcall mem_alloc
    mov [rbx].CONN.session, rax
    lea rcx, [rsp+HS_STATE]
    xor edx, edx
    lea r8, [rax].NSESS.send
    lea r9, [rax].NSESS.recv
    xcall cr_noise_split
    lea rcx, [rsp+HS_STATE]
    mov edx, HS_SECRETS
    xcall cr_wipe
    ; m2 must leave unsealed: it goes ahead of anything tx_hook will produce
    mov rcx, rbx
    lea rdx, [rsp+HS_M2]
    mov r8d, CR_HS_MSG_LEN + 2
    xcall conn_out_raw
    lea rcx, [rbx].CONN.rbuf
    mov rdx, r14
    xcall buf_consume
    lea rax, rec_rx
    mov [rbx].CONN.rx_hook, rax
    lea rax, rec_tx
    mov [rbx].CONN.tx_hook, rax
    mov rcx, rbx
    call timer_clear
    mov rcx, rbx
    call conn_ready
    ; the client may send records right behind m1
    mov rcx, rbx
    call rec_rx
    EXIT
wait_more:
    xor eax, eax
    EXIT
fail:
    lea rcx, [rsp+HS_STATE]
    mov edx, HS_SECRETS
    xcall cr_wipe
reject:
    mov eax, 1
    EXIT
hs_rx endp

; rec_rx(rcx conn) -> eax 0, nonzero = close (bad record). Decrypts every complete record
; in rbuf into ibuf, in order, and keeps a partial record. Clobbers volatiles.
; rbx = conn, rsi = offset in rbuf, rdi = session, r12 = record ciphertext length
rec_rx proc frame
    ENTRY 0, rbx, rsi, rdi, r12
    mov rbx, rcx
    mov rdi, [rbx].CONN.session
    xor esi, esi
next:
    mov rax, [rbx].CONN.rbuf.len
    sub rax, rsi
    cmp rax, 2
    jb done
    mov rcx, [rbx].CONN.rbuf.data
    movzx r12d, word ptr [rcx+rsi]
    rol r12w, 8
    lea rdx, [r12+2]
    cmp rax, rdx
    jb done
    lea rcx, [rbx].CONN.ibuf
    mov rdx, r12
    xcall buf_reserve
    lea rcx, [rdi].NSESS.recv
    mov rdx, [rbx].CONN.rbuf.data
    lea rdx, [rdx+rsi+2]
    mov r8, r12
    mov r9, [rbx].CONN.ibuf.data
    add r9, [rbx].CONN.ibuf.len
    xcall cr_record_open
    test rax, rax
    js fail
    add [rbx].CONN.ibuf.len, rax
    lea rsi, [rsi+r12+2]
    jmp next
done:
    lea rcx, [rbx].CONN.rbuf
    mov rdx, rsi
    xcall buf_consume
    xor eax, eax
    EXIT
fail:
    mov eax, 1
    EXIT
rec_rx endp

; rec_tx(rcx conn) -> eax 0. Seals all of wq into sbuf as records of at most
; CR_RECORD_MAX_PT plaintext bytes each. Clobbers volatiles.
; rbx = conn, rsi = offset in wq, rdi = session, r12 = wq length
rec_tx proc frame
    ENTRY 0, rbx, rsi, rdi, r12
    mov rbx, rcx
    mov rdi, [rbx].CONN.session
    mov r12, [rbx].CONN.wq.len
    lea rax, [r12+CR_RECORD_MAX_PT-1]
    xor edx, edx
    mov ecx, CR_RECORD_MAX_PT
    div rcx
    imul rdx, rax, CR_RECORD_OVERHEAD
    add rdx, r12
    lea rcx, [rbx].CONN.sbuf
    xcall buf_reserve
    xor esi, esi
next:
    mov r8, r12
    sub r8, rsi
    jz done
    mov eax, CR_RECORD_MAX_PT
    cmp r8, rax
    cmova r8, rax
    lea rcx, [rdi].NSESS.send
    mov rdx, [rbx].CONN.wq.data
    add rdx, rsi
    add rsi, r8
    mov r9, [rbx].CONN.sbuf.data
    add r9, [rbx].CONN.sbuf.len
    xcall cr_record_seal
    add [rbx].CONN.sbuf.len, rax
    jmp next
done:
    mov [rbx].CONN.wq.len, 0
    xor eax, eax
    EXIT
rec_tx endp

; Locals of noise_dial
ND_EPRIV    equ LOC
ND_PRO      equ LOC + 32
ND_OUT      equ ND_PRO + 32

; noise_dial(rcx conn) - a dialed link connected: start the initiator handshake as
; `@broker` with the cluster key. Sends hello || u16be len || m1 raw. Returns eax 0, or
; nonzero on failure (caller closes). Clobbers volatiles.
; rbx = conn, rsi = hs
noise_dial proc frame
    ENTRY 32 + 32 + 64 + CR_HS_MSG_LEN, rbx, rsi
    mov rbx, rcx
    mov ecx, sizeof NSESS
    xcall mem_alloc
    mov rsi, rax
    mov [rbx].CONN.hs, rax
    ; prologue = "eventsmanager/1" || hello, and hello is what goes on the wire first
    lea rcx, [rsp+ND_PRO]
    lea rdx, s_prologue
    mov r8d, PROLOGUE_LEN
    call mem_copy
    mov byte ptr [rsp+ND_PRO+PROLOGUE_LEN], BROKER_LEN
    lea rcx, [rsp+ND_PRO+PROLOGUE_LEN+1]
    lea rdx, s_broker
    mov r8d, BROKER_LEN
    call mem_copy
    lea rcx, [rsp+ND_EPRIV]
    mov edx, 32
    xcall cr_random
    test eax, eax
    jnz fail
    mov rcx, rsi
    lea rdx, g_cpsk
    lea r8, [rsp+ND_PRO]
    mov r9d, PROLOGUE_LEN + 1 + BROKER_LEN
    lea rax, [rsp+ND_EPRIV]
    mov [rsp+ARG5], rax
    xcall cr_noise_init
    lea rcx, [rsp+ND_EPRIV]
    mov edx, 32
    xcall cr_wipe
    lea rcx, [rsp+ND_OUT]
    lea rdx, [rsp+ND_PRO+PROLOGUE_LEN]
    mov r8d, 1 + BROKER_LEN
    call mem_copy
    mov byte ptr [rsp+ND_OUT+1+BROKER_LEN], 0
    mov byte ptr [rsp+ND_OUT+2+BROKER_LEN], CR_HS_MSG_LEN
    mov rcx, rsi
    xor edx, edx
    xor r8d, r8d
    lea r9, [rsp+ND_OUT+3+BROKER_LEN]
    xcall cr_noise_write_m1
    mov rcx, rbx
    lea rdx, [rsp+ND_OUT]
    mov r8d, 3 + BROKER_LEN + CR_HS_MSG_LEN
    xcall conn_out_raw
    lea rax, hsi_rx
    mov [rbx].CONN.rx_hook, rax
    mov rcx, rbx
    mov rdx, g_now
    add rdx, HANDSHAKE_TIMEOUT
    call timer_set
    xor eax, eax
    EXIT
fail:
    mov eax, 1
    EXIT
noise_dial endp

; hsi_rx(rcx conn) -> eax 0 (wait or done), nonzero = close. rx_hook of a dialed link
; until m2 arrives: read m2, split, install the record hooks, then the link is ready.
; rbx = conn, rsi = rbuf data, rdi = m2 length
hsi_rx proc frame
    ENTRY 0, rbx, rsi, rdi
    mov rbx, rcx
    mov rsi, [rbx].CONN.rbuf.data
    cmp [rbx].CONN.rbuf.len, 2
    jb wait_more
    movzx edi, word ptr [rsi]
    rol di, 8
    cmp edi, CR_HS_MSG_MAX
    ja fail
    lea rax, [rdi+2]
    cmp [rbx].CONN.rbuf.len, rax
    jb wait_more
    mov rcx, [rbx].CONN.hs
    lea rdx, [rsi+2]
    mov r8, rdi
    lea r9, g_payload
    xcall cr_noise_read_m2
    test rax, rax
    js fail
    mov ecx, sizeof NSESS
    xcall mem_alloc
    mov [rbx].CONN.session, rax
    mov rcx, [rbx].CONN.hs
    mov edx, 1
    lea r8, [rax].NSESS.send
    lea r9, [rax].NSESS.recv
    xcall cr_noise_split
    mov rcx, [rbx].CONN.hs
    mov [rbx].CONN.hs, 0
    xcall noise_free
    lea rcx, [rbx].CONN.rbuf
    lea rdx, [rdi+2]
    xcall buf_consume
    lea rax, rec_rx
    mov [rbx].CONN.rx_hook, rax
    lea rax, rec_tx
    mov [rbx].CONN.tx_hook, rax
    mov rcx, rbx
    call timer_clear
    mov rcx, rbx
    xcall link_ready
    mov rcx, rbx
    call rec_rx
    EXIT
wait_more:
    xor eax, eax
    EXIT
fail:
    mov eax, 1
    EXIT
hsi_rx endp

end
