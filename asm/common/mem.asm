; Heap allocation and raw memory primitives. Allocation failure is fatal: the process
; cannot make progress without memory and every caller would otherwise need a failure path.
include common.inc

.data
g_heap      dq 0
s_oom       db "fatal: out of memory", 0

.code

; mem_init() - caches the process heap. Clobbers volatiles.
mem_init proc frame
    ENTRY 0
    xcall GetProcessHeap
    mov g_heap, rax
    EXIT
mem_init endp

; mem_alloc(rcx size) -> rax ptr (uninitialised). Clobbers volatiles.
mem_alloc proc frame
    ENTRY 0
    mov r8, rcx
    xor edx, edx
    mov rcx, g_heap
    xcall HeapAlloc
    test rax, rax
    jz oom
    EXIT
oom:
    lea rcx, s_oom
    xcall fatal
mem_alloc endp

; mem_zalloc(rcx size) -> rax ptr (zeroed). Clobbers volatiles.
mem_zalloc proc frame
    ENTRY 0
    mov r8, rcx
    mov edx, HEAP_ZERO_MEMORY
    mov rcx, g_heap
    xcall HeapAlloc
    test rax, rax
    jz oom
    EXIT
oom:
    lea rcx, s_oom
    xcall fatal
mem_zalloc endp

; mem_realloc(rcx ptr or 0, rdx size) -> rax ptr; contents preserved. Clobbers volatiles.
mem_realloc proc frame
    ENTRY 0
    test rcx, rcx
    jz fresh
    mov r9, rdx
    mov r8, rcx
    xor edx, edx
    mov rcx, g_heap
    xcall HeapReAlloc
    test rax, rax
    jz oom
    EXIT
fresh:
    mov rcx, rdx
    xcall mem_alloc
    EXIT
oom:
    lea rcx, s_oom
    xcall fatal
mem_realloc endp

; mem_free(rcx ptr or 0). Clobbers volatiles.
mem_free proc frame
    ENTRY 0
    test rcx, rcx
    jz done
    mov r8, rcx
    xor edx, edx
    mov rcx, g_heap
    xcall HeapFree
done:
    EXIT
mem_free endp

; mem_copy(rcx dst, rdx src, r8 n). Forward copy, so dst <= src overlap is allowed.
; Clobbers rcx.
mem_copy proc frame
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    .endprolog
    mov rdi, rcx
    mov rsi, rdx
    mov rcx, r8
    rep movsb
    pop rdi
    pop rsi
    ret
mem_copy endp

; mem_cmp(rcx a, rdx b, r8 n) -> eax 0 if equal, 1 otherwise. Clobbers rcx.
mem_cmp proc frame
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    .endprolog
    mov rdi, rcx
    mov rsi, rdx
    mov rcx, r8
    xor eax, eax
    repe cmpsb
    setne al
    pop rdi
    pop rsi
    ret
mem_cmp endp

end
