; Entry point: server.exe <port>
include server.inc
include crypto.inc

.data
s_psk       db "BUS_PSK", 0
s_cpsk      db "BUS_CLUSTER_PSK", 0
s_maxconn   db "BUS_MAX_CONNECTIONS", 0
s_badpsk    db "error: BUS_PSK must be 32 bytes as 64 hex chars", 0
s_badcpsk   db "error: BUS_CLUSTER_PSK must be 32 bytes as 64 hex chars", 0
s_usage     db "usage: server <port>", 0
s_wsa       db "fatal: WSAStartup failed", 0
s_listenerr db "fatal: cannot listen on the given port", 0
s_listening db "listening "

.data?
g_wsadata   db 408 dup(?)
g_line      db 32 dup(?)
g_env       db 128 dup(?)

.code

; arg_port() -> eax port (1..65535) from the first command-line argument, or 0.
; Clobbers volatiles.
arg_port proc frame
    ENTRY 0
    xcall GetCommandLineA
    mov rcx, rax
    ; skip the program name, which may be quoted
    cmp byte ptr [rcx], '"'
    jne bare
    inc rcx
@@: mov al, [rcx]
    test al, al
    jz none
    inc rcx
    cmp al, '"'
    jne @B
    jmp spaces
bare:
@@: mov al, [rcx]
    test al, al
    jz none
    cmp al, ' '
    je spaces
    cmp al, 9
    je spaces
    inc rcx
    jmp @B
spaces:
    mov al, [rcx]
    cmp al, ' '
    je @F
    cmp al, 9
    jne digits
@@: inc rcx
    jmp spaces
digits:
    xor edx, edx
@@: mov al, [rcx+rdx]
    cmp al, '0'
    jb parse
    cmp al, '9'
    ja parse
    inc rdx
    jmp @B
parse:
    xcall parse_u32
    cmp rax, 65535
    ja none
    EXIT
none:
    xor eax, eax
    EXIT
arg_port endp

; env_key(rcx name, rdx dst32) -> eax 1 if set and valid (32 bytes written), 0 if
; unset or empty, -1 if invalid. Wipes the text copy. Clobbers volatiles.
env_key proc frame
    ENTRY 0, rbx, rsi
    mov rsi, rdx
    lea rdx, g_env
    mov r8d, sizeof g_env
    xcall GetEnvironmentVariableA
    mov ebx, eax
    test eax, eax
    jz done
    mov ebx, -1
    cmp eax, 64
    jne wipe
    lea rcx, g_env
    mov edx, 64
    mov r8, rsi
    call parse_hex
    test eax, eax
    jnz wipe
    mov ebx, 1
wipe:
    lea rcx, g_env
    mov edx, sizeof g_env
    xcall cr_wipe
done:
    mov eax, ebx
    EXIT
env_key endp

start proc frame
    ENTRY 16, rbx
    xcall crash_install
    xcall mem_init
    lea rcx, s_psk
    lea rdx, g_psk
    xcall env_key
    test eax, eax
    js bad_psk
    mov g_noise, eax
    lea rcx, s_cpsk
    lea rdx, g_cpsk
    xcall env_key
    test eax, eax
    js bad_cpsk
    mov g_has_cpsk, eax
    lea rcx, s_maxconn
    lea rdx, g_line
    mov r8d, sizeof g_line
    xcall GetEnvironmentVariableA
    test eax, eax
    jz @F
    cmp eax, sizeof g_line
    jae @F
    lea rcx, g_line
    mov edx, eax
    xcall parse_u32
    test rax, rax
    jle @F
    mov g_maxconn, eax
@@:
    xcall arg_port
    test eax, eax
    jnz have_port
    lea rcx, s_usage
    xcall fatal
have_port:
    mov ebx, eax
    mov ecx, 0202h
    lea rdx, g_wsadata
    xcall WSAStartup
    test eax, eax
    jz @F
    lea rcx, s_wsa
    xcall fatal
@@: xcall loop_init
    xcall topics_init
    xcall pending_init
    mov ecx, ebx
    xcall net_listen
    test eax, eax
    jnz @F
    lea rcx, s_listenerr
    xcall fatal
@@: mov ecx, ebx
    xcall cluster_config
    xcall cluster_start
    lea rcx, g_line
    lea rdx, s_listening
    mov r8d, sizeof s_listening
    xcall mem_copy
    lea rcx, g_line + sizeof s_listening
    mov edx, ebx
    xcall fmt_u64
    lea rcx, g_line
    mov byte ptr [rcx + rax + sizeof s_listening], 0
    mov ecx, STD_OUTPUT_HANDLE
    lea rdx, g_line
    xcall con_print
    xcall loop_run
    EXIT
bad_psk:
    lea rcx, s_badpsk
    xcall fatal
bad_cpsk:
    lea rcx, s_badcpsk
    xcall fatal
start endp

end
