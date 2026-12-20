; Dialing links (SPEC 4.7 "Dial"): address parsing, asynchronous host-name resolution
; (GetAddrInfoExW, so DNS never blocks the loop), ConnectEx, and failure accounting.
include server.inc

MAX_RESOLVES equ 16             ; each GetAddrInfoExW call costs ~0.15 ms of loop time
RESOLVE_DEFER equ 20            ; ms before a deferred name is tried again

; One in-flight GetAddrInfoExW; op stays first (OP* == RESOLVE*)
RESOLVE struct
    op          OP <>
    result      dq ?
    status      dd ?
    port        dw ?
    _pad        dw ?
    hints       db AIX_SIZE dup(?)
    wname       dw 256 dup(?)
RESOLVE ends

.data
g_resolving dd 0
s_cannot    db "cluster: cannot dial "
s_badaddr   db ": not host:port", 0
s_unres     db ": cannot resolve host", 0

.code

; dial(rcx known) - connects a link unless one is live or being dialed. Dotted IPv4 and
; localhost connect at once; other host names are resolved first (resolve_start).
; Clobbers volatiles.
dial proc frame
    ENTRY 16, rbx
    mov rbx, rcx
    cmp [rbx].KNOWN.gone, 0
    jne done
    cmp [rbx].KNOWN.dialing, 0
    jne done
    cmp [rbx].KNOWN.link, 0
    jne done
    mov [rbx].KNOWN.dialing, 1
    lea rcx, [rbx].KNOWN.address
    mov edx, [rbx].KNOWN.alen
    lea r8, [rsp+LOC]
    xcall addr_parse
    cmp eax, 1
    je connect
    test eax, eax
    jz malformed
    ; a flood of names (PEER lists are untrusted) must not monopolise the loop: beyond
    ; MAX_RESOLVES in flight, try again shortly without counting a failure
    cmp g_resolving, MAX_RESOLVES
    jb @F
    mov [rbx].KNOWN.dialing, 0
    mov rax, g_now
    add rax, RESOLVE_DEFER
    mov [rbx].KNOWN.retry_due, rax
    jmp done
@@: mov rcx, rbx
    movzx edx, word ptr [rsp+LOC].SOCKADDR_IN.port
    call resolve_start
    jmp done
connect:
    mov rcx, rbx
    lea rdx, [rsp+LOC]
    call dial_to
    jmp done
malformed:
    mov rcx, rbx
    lea rdx, s_badaddr
    call dial_failed
done:
    EXIT
dial endp

; dial_failed(rcx known, rdx reason zstr or 0) - a dial failed before a conn existed:
; report an address problem once on stderr, then the normal retry/forget rules.
; Clobbers volatiles.
dial_failed proc frame
    ENTRY 0, rbx, rsi
    mov rbx, rcx
    mov rsi, rdx
    test rsi, rsi
    jz @F
    cmp [rbx].KNOWN.warned, 0
    jne @F
    mov [rbx].KNOWN.warned, 1
    mov ecx, STD_ERROR_HANDLE
    lea rdx, s_cannot
    mov r8d, sizeof s_cannot
    xcall con_write
    mov ecx, STD_ERROR_HANDLE
    lea rdx, [rbx].KNOWN.address
    mov r8d, [rbx].KNOWN.alen
    xcall con_write
    mov ecx, STD_ERROR_HANDLE
    mov rdx, rsi
    xcall con_print
@@: mov [rbx].KNOWN.dialing, 0
    mov rcx, rbx
    call retry
    mov rcx, rbx
    call known_gc
    EXIT
dial_failed endp

; dial_to(rcx known, rdx SOCKADDR_IN*) - socket, bind, ConnectEx; known.dialing is set.
; Clobbers volatiles.
; rbx = known, rsi = socket, rdi = conn, r12 = target address
dial_to proc frame
    ENTRY 16, rbx, rsi, rdi, r12
    mov rbx, rcx
    mov r12, rdx
    xcall new_socket
    cmp rax, INVALID_SOCKET
    je failed
    mov rsi, rax
    ; buffer sizes before connecting: the window scale is fixed in the SYN exchange
    mov rcx, rsi
    mov edx, 1
    xcall sock_tune
    ; ConnectEx needs a bound socket
    mov word ptr [rsp+LOC].SOCKADDR_IN.family, AF_INET
    mov word ptr [rsp+LOC].SOCKADDR_IN.port, 0
    mov dword ptr [rsp+LOC].SOCKADDR_IN.sin_addr, 0
    mov qword ptr [rsp+LOC].SOCKADDR_IN.zero, 0
    mov rcx, rsi
    lea rdx, [rsp+LOC]
    mov r8d, sizeof SOCKADDR_IN
    xcall bind
    test eax, eax
    jnz close_sock
    mov rcx, rsi
    xcall conn_new
    test rax, rax
    jz close_sock
    mov rdi, rax
    or [rdi].CONN.flags, F_LINK
    mov [rdi].CONN.dialed, rbx
    inc [rbx].KNOWN.refs
    mov [rdi].CONN.sop.kind, K_CONNECT
    mov rcx, rsi
    mov rdx, r12
    mov r8d, sizeof SOCKADDR_IN
    xor r9d, r9d
    mov qword ptr [rsp+ARG5], 0
    mov qword ptr [rsp+ARG6], 0
    lea rax, [rdi].CONN.sop.ov
    mov [rsp+ARG7], rax
    mov rax, g_connectex
    call rax
    test eax, eax
    jnz posted
    xcall WSAGetLastError
    cmp eax, WSA_IO_PENDING
    je posted
    ; the close runs cluster_closed, which schedules the retry
    mov rcx, rdi
    xcall conn_close
    jmp done
posted:
    inc [rdi].CONN.refs
    jmp done
close_sock:
    mov rcx, rsi
    xcall closesocket
failed:
    mov rcx, rbx
    xor edx, edx
    call dial_failed
done:
    EXIT
dial_to endp

; resolve_start(rcx known, dx port in network order) - resolves the host part with
; GetAddrInfoExW asynchronously (the loop never blocks on DNS); resolve_done finishes the
; dial. Clobbers volatiles.
; rbx = known, rsi = RESOLVE, edi = port
resolve_start proc frame
    ENTRY 0, rbx, rsi, rdi
    mov rbx, rcx
    mov edi, edx
    mov ecx, sizeof RESOLVE
    xcall mem_zalloc
    mov rsi, rax
    mov [rsi].RESOLVE.op.kind, K_RESOLVE
    mov [rsi].RESOLVE.op.conn, rbx
    mov [rsi].RESOLVE.port, di
    mov dword ptr [rsi+AIX_FAMILY].RESOLVE.hints, AF_INET
    mov dword ptr [rsi+AIX_SOCKTYPE].RESOLVE.hints, SOCK_STREAM
    mov dword ptr [rsi+AIX_PROTOCOL].RESOLVE.hints, IPPROTO_TCP
    ; host = address up to the last ':', widened to UTF-16 (addresses are ASCII)
    mov ecx, [rbx].KNOWN.alen
@@: dec ecx
    cmp byte ptr [rbx+rcx].KNOWN.address, ':'
    jne @B
    xor edx, edx
@@: cmp edx, ecx
    jae @F
    movzx eax, byte ptr [rbx+rdx].KNOWN.address
    mov word ptr [rsi+rdx*2].RESOLVE.wname, ax
    inc edx
    jmp @B
@@: mov word ptr [rsi+rdx*2].RESOLVE.wname, 0
    inc [rbx].KNOWN.refs
    inc g_resolving
    lea rcx, [rsi].RESOLVE.wname
    xor edx, edx
    mov r8d, NS_ALL
    xor r9d, r9d
    lea rax, [rsi].RESOLVE.hints
    mov [rsp+ARG5], rax
    lea rax, [rsi].RESOLVE.result
    mov [rsp+ARG6], rax
    mov qword ptr [rsp+ARG7], 0
    lea rax, [rsi].RESOLVE.op.ov
    mov [rsp+ARG8], rax
    lea rax, resolve_cb
    mov [rsp+ARG9], rax
    mov qword ptr [rsp+ARG10], 0
    xcall GetAddrInfoExW
    cmp eax, WSA_IO_PENDING
    je done
    ; finished (or failed) synchronously: no callback will come
    mov [rsi].RESOLVE.status, eax
    mov rcx, rsi
    call resolve_done
done:
    EXIT
resolve_start endp

; resolve_cb(ecx error, edx bytes, r8 OVERLAPPED*) - GetAddrInfoExW completion routine. It
; may run on a system thread, so it only records the status and posts the RESOLVE to the
; completion port; everything else happens on the loop thread in resolve_done.
resolve_cb proc frame
    ENTRY 0
    mov [r8].RESOLVE.status, ecx
    mov rcx, g_iocp
    xor edx, edx
    mov r9, r8
    xor r8d, r8d
    xcall PostQueuedCompletionStatus
    EXIT
resolve_cb endp

; resolve_done(rcx RESOLVE) - on the loop thread: connect to the resolved address or count
; a failed dial. Frees the RESOLVE. Clobbers volatiles.
; rbx = RESOLVE, rsi = known
resolve_done proc frame
    ENTRY 16, rbx, rsi
    mov rbx, rcx
    mov rsi, [rbx].RESOLVE.op.conn
    dec [rsi].KNOWN.refs
    dec g_resolving
    cmp [rbx].RESOLVE.status, 0
    jne unresolved
    mov rcx, [rbx].RESOLVE.result
    test rcx, rcx
    jz unresolved
    mov rax, [rcx+AIX_ADDR]
    mov eax, [rax].SOCKADDR_IN.sin_addr
    mov [rsp+LOC].SOCKADDR_IN.sin_addr, eax
    mov ax, [rbx].RESOLVE.port
    mov [rsp+LOC].SOCKADDR_IN.port, ax
    mov [rsp+LOC].SOCKADDR_IN.family, AF_INET
    mov qword ptr [rsp+LOC].SOCKADDR_IN.zero, 0
    xcall FreeAddrInfoExW
    ; forgotten or linked (an inbound link registered) while resolving: nothing to dial
    cmp [rsi].KNOWN.gone, 0
    jne dropped
    cmp [rsi].KNOWN.link, 0
    jne dropped
    mov rcx, rsi
    lea rdx, [rsp+LOC]
    call dial_to
    jmp done
dropped:
    mov [rsi].KNOWN.dialing, 0
    mov rcx, rsi
    call known_gc
    jmp done
unresolved:
    mov rcx, [rbx].RESOLVE.result
    test rcx, rcx
    jz @F
    xcall FreeAddrInfoExW
@@: mov rcx, rsi
    lea rdx, s_unres
    call dial_failed
done:
    mov rcx, rbx
    xcall mem_free
    EXIT
resolve_done endp

; link_connect_done(rcx conn, edx bytes, r8 ntstatus) - ConnectEx completion.
; Clobbers volatiles.
link_connect_done proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    dec [rbx].CONN.refs
    mov [rbx].CONN.sop.kind, K_SEND
    test [rbx].CONN.flags, F_CLOSED
    jnz done
    test r8, r8
    jnz close
    mov rcx, [rbx].CONN.sock
    mov edx, SOL_SOCKET
    mov r8d, SO_UPDATE_CONNECT_CONTEXT
    xor r9d, r9d
    mov qword ptr [rsp+ARG5], 0
    xcall setsockopt
    cmp g_has_cpsk, 0
    je plain
    mov rcx, rbx
    xcall noise_dial
    test eax, eax
    jnz close
    jmp recv
plain:
    mov rcx, rbx
    call link_ready
recv:
    mov rcx, rbx
    xcall conn_recv_post
    test eax, eax
    jnz done
close:
    mov rcx, rbx
    xcall conn_close
done:
    EXIT
link_connect_done endp

end
