; Frame builder for frames the broker composes (PEER, SUB with counts, CLUSTER, LOAD,
; REDIRECT): one frame at a time in g_fb; conn_out copies it.
include server.inc

.data?
g_fb        BUF <>

.code

; fb_begin(ecx type, rdx topic, r8 tlen) - starts a frame with rid 0. Clobbers volatiles.
fb_begin proc frame
    ENTRY 0, rbx, rsi, rdi
    mov ebx, ecx
    mov rsi, rdx
    mov rdi, r8
    mov g_fb.len, 0
    lea rcx, g_fb
    lea rdx, [rdi+HEAD]
    xcall buf_reserve
    mov dword ptr [rax], 0
    mov [rax+4], bl
    mov dword ptr [rax+5], 0
    mov [rax+9], dil
    lea rcx, [rax+HEAD]
    mov rdx, rsi
    mov r8, rdi
    call mem_copy
    lea rax, [rdi+HEAD]
    mov g_fb.len, rax
    EXIT
fb_begin endp

; fb_add(rcx bytes, rdx len). Clobbers volatiles.
fb_add proc frame
    ENTRY 0
    mov r8, rdx
    mov rdx, rcx
    lea rcx, g_fb
    xcall buf_append
    EXIT
fb_add endp

; fb_char(cl). Clobbers volatiles.
fb_char proc frame
    ENTRY 0, rbx
    mov ebx, ecx
    lea rcx, g_fb
    mov edx, 1
    xcall buf_reserve
    mov rcx, g_fb.len
    mov [rax+rcx], bl
    inc g_fb.len
    EXIT
fb_char endp

; fb_json_str(rcx bytes, rdx len) - appends a JSON string literal. Clobbers volatiles.
fb_json_str proc frame
    ENTRY 0, rbx, rsi
    mov rbx, rcx
    lea rsi, [rcx+rdx]
    mov ecx, '"'
    call fb_char
next:
    cmp rbx, rsi
    jae done
    movzx ecx, byte ptr [rbx]
    cmp cl, '"'
    je esc
    cmp cl, '\'
    jne plain
esc:
    mov ecx, '\'
    call fb_char
    movzx ecx, byte ptr [rbx]
plain:
    call fb_char
    inc rbx
    jmp next
done:
    mov ecx, '"'
    call fb_char
    EXIT
fb_json_str endp

; fb_double(xmm0) - appends a JSON number (SPEC: plain decimal, <= 6 fraction digits).
; Clobbers volatiles.
fb_double proc frame
    ENTRY 48
    lea rcx, [rsp+LOC]
    call fmt_double
    lea rcx, [rsp+LOC]
    mov rdx, rax
    call fb_add
    EXIT
fb_double endp

; fb_end() -> rax frame, rdx length (patches the length field). Leaf; clobbers rax, rcx, rdx.
fb_end proc
    mov rdx, g_fb.len
    mov rax, g_fb.data
    lea ecx, [rdx-4]
    bswap ecx
    mov [rax], ecx
    ret
fb_end endp

end
