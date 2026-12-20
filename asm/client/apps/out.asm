; Tool output (bench, emcli): a line buffer written to stdout with LF endings, and the
; command line split into arguments.
include apps.inc

OUT_CAP     equ 8192
MAX_ARGS    equ 64

.data
g_olen      dq 0
g_argc      dd 0

.data?
g_obuf      db OUT_CAP dup(?)
g_argv      dq MAX_ARGS dup(?)

.code

; out_mem(rcx ptr, rdx len) - appends (flushes first when full). Clobbers volatiles.
out_mem proc frame
    ENTRY 0, rbx, rsi
    mov rbx, rcx
    mov rsi, rdx
    mov rax, g_olen
    add rax, rsi
    cmp rax, OUT_CAP
    jbe @F
    xcall out_flush
@@: lea rcx, g_obuf
    add rcx, g_olen
    mov rdx, rbx
    mov r8, rsi
    xcall mem_copy
    add g_olen, rsi
    EXIT
out_mem endp

; out_str(rcx zstr). Clobbers volatiles.
out_str proc frame
    ENTRY 0, rbx
    mov rbx, rcx
    call str_len
    mov rcx, rbx
    mov rdx, rax
    xcall out_mem
    EXIT
out_str endp

; out_i64(rcx value) - signed decimal. Clobbers volatiles.
out_i64 proc frame
    ENTRY 32
    mov rdx, rcx
    lea rcx, [rsp+LOC]
    call bus_fmt_i64
    lea rcx, [rsp+LOC]
    mov rdx, rax
    xcall out_mem
    EXIT
out_i64 endp

; out_comma(rcx value) - unsigned decimal with thousands separators. Clobbers volatiles.
; locals: [0..31] digits, [32..63] grouped
out_comma proc frame
    ENTRY 64
    mov rdx, rcx
    lea rcx, [rsp+LOC]
    call fmt_u64
    ; r8 = source index, r9 = dest index, r10 = digits left
    xor r8d, r8d
    xor r9d, r9d
    mov r10, rax
@@: mov al, byte ptr [rsp+LOC+r8]
    mov byte ptr [rsp+LOC+32+r9], al
    inc r8
    inc r9
    dec r10
    jz done
    mov rax, r10
    xor edx, edx
    mov ecx, 3
    div rcx
    test edx, edx
    jnz @B
    mov byte ptr [rsp+LOC+32+r9], ','
    inc r9
    jmp @B
done:
    lea rcx, [rsp+LOC+32]
    mov rdx, r9
    xcall out_mem
    EXIT
out_comma endp

; out_flush() - writes the buffer to stdout. Clobbers volatiles.
out_flush proc frame
    ENTRY 0
    mov r8, g_olen
    test r8, r8
    jz done
    mov ecx, STD_OUTPUT_HANDLE
    lea rdx, g_obuf
    xcall con_write
    mov g_olen, 0
done:
    EXIT
out_flush endp

; args_parse() -> eax argc; g_argv[i] are NUL-terminated copies. Double quotes group.
; Clobbers volatiles.
; rbx = source, rsi = destination, edi = argc
args_parse proc frame
    ENTRY 0, rbx, rsi, rdi
    xcall GetCommandLineA
    mov rbx, rax
    mov rcx, rax
    call str_len
    lea rcx, [rax+1]
    xcall mem_alloc
    mov rsi, rax
    xor edi, edi
skip:
    mov al, [rbx]
    test al, al
    jz done
    cmp al, ' '
    je @F
    cmp al, 9
    jne token
@@: inc rbx
    jmp skip
token:
    cmp edi, MAX_ARGS
    jae done
    lea rcx, g_argv
    mov [rcx+rdi*8], rsi
    inc edi
    xor edx, edx                    ; inside quotes
chr:
    mov al, [rbx]
    test al, al
    jz endtok
    cmp al, '"'
    jne @F
    xor edx, 1
    inc rbx
    jmp chr
@@: test edx, edx
    jnz copy
    cmp al, ' '
    je endtok
    cmp al, 9
    je endtok
copy:
    mov [rsi], al
    inc rsi
    inc rbx
    jmp chr
endtok:
    mov byte ptr [rsi], 0
    inc rsi
    jmp skip
done:
    mov g_argc, edi
    mov eax, edi
    EXIT
args_parse endp

end
