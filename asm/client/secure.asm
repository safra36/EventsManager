; Noise NNpsk0 initiator transport (SPEC 3): handshake, then AES-256-GCM records both ways.
include internal.inc

.data
s_proto     db "eventsmanager/1"
PROTO_LEN   equ $ - s_proto

.code

; sec_start(rcx cc) -> eax 0 ok / 1 failed. Queues hello || u16be(len m1) || m1 straight into
; the send buffer (it is not a frame, so it must bypass record sealing). Clobbers volatiles.
; rbx = cc, rsi = client, rdi = hs
; locals: [0..31] ephemeral private key, [32..] prologue
sec_start proc frame
    ENTRY 320, rbx, rsi, rdi
    mov rbx, rcx
    mov rsi, [rbx].CC.owner
    mov ecx, CR_NOISE_HS_SIZE
    xcall mem_zalloc
    mov rdi, rax
    mov [rbx].CC.hs, rax
    lea rcx, [rsp+LOC]
    mov edx, 32
    xcall cr_random
    test eax, eax
    jnz fail
    lea rcx, [rsp+LOC+32]
    lea rdx, s_proto
    mov r8d, PROTO_LEN
    xcall mem_copy
    lea rcx, [rsp+LOC+32+PROTO_LEN]
    lea rdx, [rsi].CLIENT.hello
    mov r8d, [rsi].CLIENT.hellolen
    xcall mem_copy
    mov rcx, rdi
    lea rdx, [rsi].CLIENT.psk
    lea r8, [rsp+LOC+32]
    mov r9d, [rsi].CLIENT.hellolen
    add r9d, PROTO_LEN
    lea rax, [rsp+LOC]
    mov [rsp+ARG5], rax
    xcall cr_noise_init
    lea rcx, [rsp+LOC]
    mov edx, 32
    xcall cr_wipe
    lea rcx, [rbx].CC.sbuf
    mov edx, [rsi].CLIENT.hellolen
    add edx, 2 + CR_HS_MSG_LEN
    xcall buf_reserve
    add rax, [rbx].CC.sbuf.len
    mov rcx, rax
    lea rdx, [rsi].CLIENT.hello
    mov r8d, [rsi].CLIENT.hellolen
    xcall mem_copy
    mov eax, [rsi].CLIENT.hellolen
    add rax, [rbx].CC.sbuf.data
    add rax, [rbx].CC.sbuf.len
    mov word ptr [rax], 3000h      ; u16be 48
    lea r9, [rax+2]
    mov rcx, rdi
    xor edx, edx
    xor r8d, r8d
    xcall cr_noise_write_m1
    mov eax, [rsi].CLIENT.hellolen
    add eax, 2 + CR_HS_MSG_LEN
    add [rbx].CC.sbuf.len, rax
    mov rcx, rbx
    call mark_dirty
    xor eax, eax
    EXIT
fail:
    mov eax, 1
    EXIT
sec_start endp

; sec_rx(rcx cc) -> eax 0 ok / 1 close. Consumes rbuf: first the m2 handshake message, then
; whole records, decrypted in order and appended to ibuf. Clobbers volatiles.
; rbx = cc, rsi = offset into rbuf, rdi = record length
sec_rx proc frame
    ENTRY 1040, rbx, rsi, rdi
    mov rbx, rcx
    cmp [rbx].CC.hs, 0
    je records
    cmp [rbx].CC.rbuf.len, 2
    jb ok
    mov rax, [rbx].CC.rbuf.data
    movzx edi, word ptr [rax]
    rol di, 8
    cmp edi, CR_HS_MSG_MAX
    ja fail
    lea rax, [rdi+2]
    cmp [rbx].CC.rbuf.len, rax
    jb ok
    mov rcx, [rbx].CC.hs
    mov rdx, [rbx].CC.rbuf.data
    add rdx, 2
    mov r8, rdi
    lea r9, [rsp+LOC]
    xcall cr_noise_read_m2
    cmp rax, -1
    je fail
    mov ecx, CR_NOISE_CS_SIZE
    xcall mem_alloc
    mov [rbx].CC.txcs, rax
    mov ecx, CR_NOISE_CS_SIZE
    xcall mem_alloc
    mov [rbx].CC.rxcs, rax
    mov rcx, [rbx].CC.hs
    mov edx, 1
    mov r8, [rbx].CC.txcs
    mov r9, rax
    xcall cr_noise_split
    mov rcx, [rbx].CC.hs
    mov edx, CR_NOISE_HS_SIZE
    xcall cr_wipe
    mov rcx, [rbx].CC.hs
    xcall mem_free
    mov [rbx].CC.hs, 0
    lea rcx, [rbx].CC.rbuf
    lea rdx, [rdi+2]
    xcall buf_consume
    or [rbx].CC.flags, F_READY
    mov rcx, rbx
    xcall client_conn_ready
    test [rbx].CC.flags, F_CLOSED
    jnz ok
records:
    xor esi, esi
next:
    mov rax, [rbx].CC.rbuf.len
    sub rax, rsi
    cmp rax, 2
    jb consumed
    mov rcx, [rbx].CC.rbuf.data
    movzx edi, word ptr [rcx+rsi]
    rol di, 8
    lea rdx, [rdi+2]
    cmp rax, rdx
    jb consumed
    lea rcx, [rbx].CC.ibuf
    mov rdx, rdi
    xcall buf_reserve
    mov r9, rax
    add r9, [rbx].CC.ibuf.len
    mov rcx, [rbx].CC.rxcs
    mov rdx, [rbx].CC.rbuf.data
    lea rdx, [rdx+rsi+2]
    mov r8, rdi
    xcall cr_record_open
    cmp rax, -1
    je fail
    add [rbx].CC.ibuf.len, rax
    lea rsi, [rsi+rdi+2]
    jmp next
consumed:
    lea rcx, [rbx].CC.rbuf
    mov rdx, rsi
    xcall buf_consume
    ; a burst must not pin its peak receive buffer
    cmp [rbx].CC.rbuf.len, 0
    jne ok
    cmp [rbx].CC.rbuf.cap, BUF_KEEP * 4
    jbe ok
    lea rcx, [rbx].CC.rbuf
    xcall buf_free
ok:
    xor eax, eax
    EXIT
fail:
    mov eax, 1
    EXIT
sec_rx endp

; sec_tx(rcx cc) -> eax 0. Seals all of wq into as few records as possible, appended to sbuf.
; Clobbers volatiles.
; rbx = cc, rsi = offset into wq, rdi = chunk
sec_tx proc frame
    ENTRY 0, rbx, rsi, rdi
    mov rbx, rcx
    xor esi, esi
next:
    mov rdi, [rbx].CC.wq.len
    sub rdi, rsi
    jz done
    mov eax, CR_RECORD_MAX_PT
    cmp rdi, rax
    cmova rdi, rax
    lea rcx, [rbx].CC.sbuf
    lea rdx, [rdi+CR_RECORD_OVERHEAD]
    xcall buf_reserve
    mov r9, rax
    add r9, [rbx].CC.sbuf.len
    mov rcx, [rbx].CC.txcs
    mov rdx, [rbx].CC.wq.data
    add rdx, rsi
    mov r8, rdi
    xcall cr_record_seal
    add [rbx].CC.sbuf.len, rax
    add rsi, rdi
    jmp next
done:
    mov [rbx].CC.wq.len, 0
    xor eax, eax
    EXIT
sec_tx endp

end
