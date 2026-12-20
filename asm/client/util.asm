; Small public helpers: PSK hex parsing and the minimal JSON the tools need
include internal.inc

.code

; bus_parse_psk(rcx hex zstr, rdx out32) -> eax 0 ok, 1 if not exactly 64 hex digits.
; Leaf; clobbers rax, rcx, rdx, r8, r9, r10.
bus_parse_psk proc
    xor r8d, r8d
next:
    movzx eax, byte ptr [rcx+r8]
    test eax, eax
    jz ended
    cmp r8d, 64
    jae bad
    or eax, 20h                     ; folds A-F to a-f; digits are unaffected
    sub eax, '0'
    cmp eax, 9
    jbe digit
    sub eax, 'a' - '0'
    cmp eax, 5
    ja bad
    add eax, 10
digit:
    mov r9d, r8d
    shr r9d, 1
    test r8d, 1
    jnz lownib
    shl eax, 4
    mov [rdx+r9], al
    jmp @F
lownib:
    or [rdx+r9], al
@@: inc r8d
    jmp next
ended:
    cmp r8d, 64
    jne bad
    xor eax, eax
    ret
bad:
    mov eax, 1
    ret
bus_parse_psk endp

; bus_json_ints(rcx ptr, rdx len, r8 qword* out, r9 max) -> rax count, or -1 if not a JSON
; array of at most max integers. Leaf; clobbers rax, rcx, rdx, r10, r11.
; rcx = cursor, rdx = end, r10 = count, r11 = value
bus_json_ints proc frame
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    .endprolog
    add rdx, rcx
    xor r10d, r10d
    call skipws
    cmp rcx, rdx
    jae bad
    cmp byte ptr [rcx], '['
    jne bad
    inc rcx
    call skipws
    cmp rcx, rdx
    jae bad
    cmp byte ptr [rcx], ']'
    je close
value:
    call skipws
    xor esi, esi                    ; negative flag
    cmp rcx, rdx
    jae bad
    cmp byte ptr [rcx], '-'
    jne @F
    inc esi
    inc rcx
@@: xor r11d, r11d
    xor ebx, ebx                    ; digit count
digits:
    cmp rcx, rdx
    jae enddig
    movzx eax, byte ptr [rcx]
    sub eax, '0'
    cmp eax, 9
    ja enddig
    imul r11, r11, 10
    add r11, rax
    inc rcx
    inc ebx
    jmp digits
enddig:
    test ebx, ebx
    jz bad
    test esi, esi
    jz @F
    neg r11
@@: cmp r10, r9
    jae bad
    mov [r8+r10*8], r11
    inc r10
    call skipws
    cmp rcx, rdx
    jae bad
    mov al, [rcx]
    inc rcx
    cmp al, ','
    je value
    cmp al, ']'
    jne bad
    jmp tail
close:
    inc rcx
tail:
    call skipws
    cmp rcx, rdx
    jne bad
    mov rax, r10
    jmp done
bad:
    mov rax, -1
done:
    pop rsi
    pop rbx
    ret
; skipws: advances rcx over JSON whitespace below rdx; clobbers al
skipws:
    cmp rcx, rdx
    jae @F
    mov al, [rcx]
    cmp al, ' '
    je ws
    cmp al, 9
    je ws
    cmp al, 10
    je ws
    cmp al, 13
    jne @F
ws: inc rcx
    jmp skipws
@@: ret
bus_json_ints endp

; bus_fmt_i64(rcx dst, rdx value) -> rax length. Leaf; clobbers rcx, rdx, r8-r11.
bus_fmt_i64 proc
    test rdx, rdx
    jns fmt_u64
    mov byte ptr [rcx], '-'
    inc rcx
    neg rdx
    call fmt_u64
    inc rax
    ret
bus_fmt_i64 endp

end
