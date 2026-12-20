; Listening socket and AcceptEx pipeline (ACCEPTS accepts kept outstanding)
include server.inc

; One outstanding AcceptEx; op must stay first (OP* == ACCEPTOR*)
ACCEPTOR struct
    op          OP <>
    sock        dq ?
    idle        dd ?            ; 1 = not posted (re-armed by accept_rearm)
    nbytes      dd ?
    addrs       db 64 dup(?)    ; 2 x (sizeof sockaddr_in + 16)
ACCEPTOR ends

.data
s_localhost db "localhost"
g_lsock     dq INVALID_SOCKET
g_acceptex  dq 0
; WSAID_ACCEPTEX {b5367df1-cbac-11cf-95ca-00805f48a192}
c_guid_acceptex dd 0b5367df1h
            dw 0cbach, 11cfh
            db 95h, 0cah, 00h, 80h, 5fh, 48h, 0a1h, 92h

.data?
align 16
g_acceptors ACCEPTOR ACCEPTS dup(<>)

.code

; sock_tune(rcx socket, edx buffers) - TCP_NODELAY, plus 4 MB SO_SNDBUF/SO_RCVBUF when
; buffers != 0 (Windows' 64 KB default stalls writers, SPEC 1). Clobbers volatiles.
sock_tune proc frame
    ENTRY 16, rbx, rsi
    mov rbx, rcx
    mov esi, edx
    mov dword ptr [rsp+LOC], 1
    mov edx, IPPROTO_TCP
    mov r8d, TCP_NODELAY
    lea r9, [rsp+LOC]
    mov qword ptr [rsp+ARG5], 4
    xcall setsockopt
    test esi, esi
    jz done
    mov dword ptr [rsp+LOC], SOCK_BUF
    mov rcx, rbx
    mov edx, SOL_SOCKET
    mov r8d, SO_SNDBUF
    lea r9, [rsp+LOC]
    mov qword ptr [rsp+ARG5], 4
    xcall setsockopt
    mov rcx, rbx
    mov edx, SOL_SOCKET
    mov r8d, SO_RCVBUF
    lea r9, [rsp+LOC]
    mov qword ptr [rsp+ARG5], 4
    xcall setsockopt
done:
    EXIT
sock_tune endp

; new_socket() -> rax overlapped TCP socket or INVALID_SOCKET. Clobbers volatiles.
new_socket proc frame
    ENTRY 0
    mov ecx, AF_INET
    mov edx, SOCK_STREAM
    mov r8d, IPPROTO_TCP
    xor r9d, r9d
    mov qword ptr [rsp+ARG5], 0
    mov qword ptr [rsp+ARG6], WSA_FLAG_OVERLAPPED
    xcall WSASocketW
    EXIT
new_socket endp

; net_listen(ecx port) -> eax 1 on success, 0 on failure. Listens on 0.0.0.0:port and
; posts the accepts. Buffer sizes go on the listener before listen(): accepted sockets
; inherit them, and the receive window scale is fixed in the SYN exchange.
; Clobbers volatiles.
; ebx = port, rsi = socket
net_listen proc frame
    ENTRY 32, rbx, rsi, rdi
    mov ebx, ecx
    xcall new_socket
    cmp rax, INVALID_SOCKET
    je fail
    mov rsi, rax
    mov g_lsock, rax
    mov rcx, rsi
    mov edx, 1
    xcall sock_tune
    mov word ptr [rsp+LOC].SOCKADDR_IN.family, AF_INET
    mov eax, ebx
    xchg al, ah
    mov word ptr [rsp+LOC].SOCKADDR_IN.port, ax
    mov dword ptr [rsp+LOC].SOCKADDR_IN.sin_addr, 0
    mov qword ptr [rsp+LOC].SOCKADDR_IN.zero, 0
    mov rcx, rsi
    lea rdx, [rsp+LOC]
    mov r8d, sizeof SOCKADDR_IN
    xcall bind
    test eax, eax
    jnz fail
    mov rcx, rsi
    mov edx, SOMAXCONN
    xcall listen
    test eax, eax
    jnz fail
    mov rcx, rsi
    xcall loop_attach
    test eax, eax
    jz fail
    mov rcx, rsi
    mov edx, SIO_GET_EXTENSION_FUNCTION_POINTER
    lea r8, c_guid_acceptex
    mov r9d, 16
    lea rax, g_acceptex
    mov [rsp+ARG5], rax
    mov qword ptr [rsp+ARG6], 8
    lea rax, [rsp+LOC+16]
    mov [rsp+ARG7], rax
    mov qword ptr [rsp+ARG8], 0
    mov qword ptr [rsp+ARG9], 0
    xcall WSAIoctl
    test eax, eax
    jnz fail
    lea rdi, g_acceptors
    mov ebx, ACCEPTS
@@: mov [rdi].ACCEPTOR.op.kind, K_ACCEPT
    mov [rdi].ACCEPTOR.op.conn, rdi
    mov rcx, rdi
    call accept_post
    add rdi, sizeof ACCEPTOR
    dec ebx
    jnz @B
    mov eax, 1
    EXIT
fail:
    xor eax, eax
    EXIT
net_listen endp

; accept_post(rcx acceptor) - creates a socket and posts AcceptEx; on failure the acceptor
; is left idle for accept_rearm. Clobbers volatiles.
accept_post proc frame
    ENTRY 0, rbx, rsi
    mov rbx, rcx
    mov [rbx].ACCEPTOR.idle, 1
    xcall new_socket
    cmp rax, INVALID_SOCKET
    je done
    mov rsi, rax
    mov [rbx].ACCEPTOR.sock, rax
    xor eax, eax
    mov [rbx].ACCEPTOR.op.ov.Internal, rax
    mov [rbx].ACCEPTOR.op.ov.InternalHigh, rax
    mov qword ptr [rbx].ACCEPTOR.op.ov.OffsetLow, rax
    mov [rbx].ACCEPTOR.op.ov.hEvent, rax
    mov rcx, g_lsock
    mov rdx, rsi
    lea r8, [rbx].ACCEPTOR.addrs
    xor r9d, r9d
    mov qword ptr [rsp+ARG5], 32
    mov qword ptr [rsp+ARG6], 32
    lea rax, [rbx].ACCEPTOR.nbytes
    mov [rsp+ARG7], rax
    mov [rsp+ARG8], rbx
    mov rax, g_acceptex
    xcall rax
    test eax, eax
    jnz posted
    xcall WSAGetLastError
    cmp eax, WSA_IO_PENDING
    je posted
    mov rcx, rsi
    xcall closesocket
    jmp done
posted:
    mov [rbx].ACCEPTOR.idle, 0
done:
    EXIT
accept_post endp

; accept_done(rcx acceptor, edx bytes, r8 ntstatus) - AcceptEx completion: make the
; socket a conn, welcome it, start receiving, and post the next accept. Clobbers volatiles.
; rbx = acceptor, rsi = socket, rdi = conn
accept_done proc frame
    ENTRY 16, rbx, rsi, rdi
    mov rbx, rcx
    mov rsi, [rbx].ACCEPTOR.sock
    test r8, r8
    jnz reject
    ; over the cap: close at once (links can't be told apart yet; they are uncounted later)
    mov eax, g_nclients
    cmp eax, g_maxconn
    jae reject
    mov rcx, rsi
    mov edx, SOL_SOCKET
    mov r8d, SO_UPDATE_ACCEPT_CONTEXT
    lea r9, g_lsock
    mov qword ptr [rsp+ARG5], 8
    xcall setsockopt
    mov rcx, rsi
    xor edx, edx
    xcall sock_tune
    mov rcx, rsi
    xcall conn_new
    test rax, rax
    jz reject
    mov rdi, rax
    or [rdi].CONN.flags, F_COUNTED
    inc g_nclients
    mov rcx, rdi
    cmp g_noise, 0
    je plain
    xcall noise_accept
    jmp recv
plain:
    call conn_ready
recv:
    mov rcx, rdi
    xcall conn_recv_post
    test eax, eax
    jnz repost
    mov rcx, rdi
    xcall conn_close
    jmp repost
reject:
    mov rcx, rsi
    xcall closesocket
repost:
    mov rcx, rbx
    xcall accept_post
    EXIT
accept_done endp

; accept_rearm() - retries acceptors whose AcceptEx could not be posted. Clobbers volatiles.
accept_rearm proc frame
    ENTRY 0, rbx, rsi
    lea rbx, g_acceptors
    mov esi, ACCEPTS
next:
    cmp [rbx].ACCEPTOR.idle, 0
    je @F
    mov rcx, rbx
    xcall accept_post
@@: add rbx, sizeof ACCEPTOR
    dec esi
    jnz next
    EXIT
accept_rearm endp

; addr_parse(rcx text, rdx len, r8 SOCKADDR_IN*) -> eax 1 if "a.b.c.d:port" or
; "localhost:port" (sockaddr complete), 2 if "host:port" with another host name (port,
; family set; the address needs resolving), 0 if malformed. Leaf; clobbers rax, rcx, rdx, r9-r11.
addr_parse proc
    ; r9 = position of the last ':'
    lea r9, [rcx+rdx]
@@: dec r9
    cmp r9, rcx
    jb bad
    cmp byte ptr [r9], ':'
    jne @B
    ; port
    lea r10, [r9+1]
    lea r11, [rcx+rdx]
    xor eax, eax
    cmp r10, r11
    jae bad
port_digit:
    cmp r10, r11
    jae port_done
    movzx edx, byte ptr [r10]
    sub edx, '0'
    cmp edx, 9
    ja bad
    imul eax, eax, 10
    add eax, edx
    cmp eax, 65535
    ja bad
    inc r10
    jmp port_digit
port_done:
    test eax, eax
    jz bad
    xchg al, ah
    mov [r8].SOCKADDR_IN.port, ax
    mov [r8].SOCKADDR_IN.family, AF_INET
    mov qword ptr [r8].SOCKADDR_IN.zero, 0
    ; host
    mov rax, r9
    sub rax, rcx
    jz bad
    cmp rax, 9
    jne quad
    mov rax, qword ptr s_localhost
    cmp [rcx], rax
    jne quad
    mov al, s_localhost+8
    cmp [rcx+8], al
    jne quad
    mov [r8].SOCKADDR_IN.sin_addr, 0100007Fh
    mov eax, 1
    ret
quad:
    ; r11d = parts stored, edx = part value, eax = digits in part, r10d = char
    xor r11d, r11d
part:
    xor edx, edx
    xor eax, eax
digit:
    cmp rcx, r9
    jae part_end
    movzx r10d, byte ptr [rcx]
    cmp r10d, '.'
    je part_end
    sub r10d, '0'
    cmp r10d, 9
    ja named
    imul edx, edx, 10
    add edx, r10d
    cmp edx, 255
    ja named
    inc eax
    inc rcx
    jmp digit
part_end:
    test eax, eax
    jz named
    cmp r11d, 4
    jae named
    ; network byte order: the first part is the lowest-addressed byte
    mov [r8+r11+4], dl
    inc r11d
    cmp rcx, r9
    jae quad_end
    inc rcx
    jmp part
quad_end:
    cmp r11d, 4
    jne named
    mov eax, 1
    ret
named:
    mov eax, 2
    ret
bad:
    xor eax, eax
    ret
addr_parse endp

end
