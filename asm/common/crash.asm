; Crash reporter: without a CRT an unhandled exception is a silent exit, so print the
; exception code and the faulting RVA (map it to a proc with the linker's -MAP output).
include common.inc

.data
s_crash     db "crash: code 00000000 at rva 00000000", 0

.code

; crash_install() - registers the unhandled-exception filter. Clobbers volatiles.
crash_install proc frame
    ENTRY 0
    lea rcx, crash_filter
    xcall SetUnhandledExceptionFilter
    EXIT
crash_install endp

; crash_filter(rcx EXCEPTION_POINTERS*) - prints the report and exits with code 3.
crash_filter proc frame
    ENTRY 0, rbx, rsi
    mov rax, [rcx]
    mov ebx, [rax+EXC_CODE]
    mov rsi, [rax+EXC_ADDRESS]
    xor ecx, ecx
    xcall GetModuleHandleA
    sub rsi, rax
    lea rcx, s_crash+12
    mov edx, ebx
    mov r8d, 8
    xcall fmt_hex
    lea rcx, s_crash+28
    mov rdx, rsi
    mov r8d, 8
    xcall fmt_hex
    mov ecx, STD_ERROR_HANDLE
    lea rdx, s_crash
    xcall con_print
    mov ecx, 3
    xcall ExitProcess
    EXIT
crash_filter endp

end
