; The little JSON the broker reads and writes: numbers (LOAD) and string arrays (PEER, CLUSTER)
include common.inc

.data
c_1e6       real8 1000000.0
c_ten       real8 10.0

.code

; fmt_double(rcx dst, xmm0 value) -> rax length. Rounds to 6 fraction digits, trims
; trailing zeros, no exponent, integers without a fraction. Clobbers volatiles.
; rbx = dst cursor, rsi = start, rdi = fraction (millionths)
fmt_double proc frame
    ENTRY 16, rbx, rsi, rdi
    mov rbx, rcx
    mov rsi, rcx
    xorpd xmm1, xmm1
    comisd xmm0, xmm1
    jae @F
    mov byte ptr [rbx], '-'
    inc rbx
    subsd xmm1, xmm0
    movapd xmm0, xmm1
@@: mulsd xmm0, c_1e6
    cvtsd2si rax, xmm0
    xor edx, edx
    mov ecx, 1000000
    div rcx
    mov rdi, rdx
    mov rcx, rbx
    mov rdx, rax
    call fmt_u64
    add rbx, rax
    test rdi, rdi
    jz done
    mov byte ptr [rbx], '.'
    inc rbx
    lea rcx, [rsp+LOC]
    mov rdx, rdi
    add rdx, 1000000            ; leading 1 keeps the zero padding; skipped below
    call fmt_u64
    mov ecx, 6
@@: cmp byte ptr [rsp+LOC+rcx], '0'
    jne @F
    dec ecx
    jmp @B
@@: xor edx, edx
copy:
    mov al, byte ptr [rsp+LOC+rdx+1]
    mov [rbx], al
    inc rbx
    inc edx
    cmp edx, ecx
    jb copy
done:
    mov rax, rbx
    sub rax, rsi
    EXIT
fmt_double endp

; parse_double(rcx p, rdx end) -> rax position after the number (0 if none), xmm0 value.
; JSON number grammar (sign, digits, fraction, exponent). Leaf; clobbers rax, rcx, r8-r11, xmm0-xmm2.
parse_double proc
    xorpd xmm0, xmm0
    xor r8d, r8d                ; negative
    xor r9d, r9d                ; digits seen
    xor r10d, r10d              ; decimal exponent
    cmp rcx, rdx
    jae none
    cmp byte ptr [rcx], '-'
    jne int_part
    mov r8d, 1
    inc rcx
int_part:
    cmp rcx, rdx
    jae scale
    movzx eax, byte ptr [rcx]
    sub eax, '0'
    cmp eax, 9
    ja frac
    mulsd xmm0, c_ten
    cvtsi2sd xmm1, eax
    addsd xmm0, xmm1
    inc r9d
    inc rcx
    jmp int_part
frac:
    cmp byte ptr [rcx], '.'
    jne expo
    inc rcx
frac_digit:
    cmp rcx, rdx
    jae scale
    movzx eax, byte ptr [rcx]
    sub eax, '0'
    cmp eax, 9
    ja expo
    mulsd xmm0, c_ten
    cvtsi2sd xmm1, eax
    addsd xmm0, xmm1
    inc r9d
    dec r10d
    inc rcx
    jmp frac_digit
expo:
    mov al, [rcx]
    or al, 20h
    cmp al, 'e'
    jne scale
    inc rcx
    xor r11d, r11d
    cmp rcx, rdx
    jae scale
    cmp byte ptr [rcx], '-'
    jne @F
    or r8d, 2                   ; bit 1 = negative exponent
    inc rcx
    jmp e_digit
@@: cmp byte ptr [rcx], '+'
    jne e_digit
    inc rcx
e_digit:
    cmp rcx, rdx
    jae e_done
    movzx eax, byte ptr [rcx]
    sub eax, '0'
    cmp eax, 9
    ja e_done
    imul r11d, r11d, 10
    add r11d, eax
    cmp r11d, 400
    jbe @F
    mov r11d, 400
@@: inc rcx
    jmp e_digit
e_done:
    test r8d, 2
    jz @F
    neg r11d
@@: add r10d, r11d
scale:
    test r9d, r9d
    jz none
    movsd xmm2, c_ten
s_up:
    cmp r10d, 0
    jle s_down
    mulsd xmm0, xmm2
    dec r10d
    jmp s_up
s_down:
    cmp r10d, 0
    jge sign
    divsd xmm0, xmm2
    inc r10d
    jmp s_down
sign:
    test r8d, 1
    jz @F
    xorpd xmm1, xmm1
    subsd xmm1, xmm0
    movapd xmm0, xmm1
@@: mov rax, rcx
    ret
none:
    xorpd xmm0, xmm0
    xor eax, eax
    ret
parse_double endp

; json_next_str(rcx p, rdx end, r8 out255) -> rax position after the next string literal
; (0 = no more), r8 its decoded length in out, or -1 if longer than 255 bytes (callers skip
; it). Only single-character escapes are decoded (addresses need nothing more).
; Leaf; clobbers rax, rcx, rdx, r8, r9.
json_next_str proc
    mov r9, r8
@@: cmp rcx, rdx
    jae none
    cmp byte ptr [rcx], '"'
    je open
    inc rcx
    jmp @B
open:
    inc rcx
    xor r8d, r8d
    ; r9 = out + 0 .. stays the base; bytes go to [r9 + r8]
next:
    cmp rcx, rdx
    jae none
    mov al, [rcx]
    inc rcx
    cmp al, '"'
    je close
    cmp al, '\'
    jne put
    cmp rcx, rdx
    jae none
    mov al, [rcx]
    inc rcx
put:
    cmp r8, 255
    jae long_
    mov [r9+r8], al
long_:
    inc r8
    jmp next
close:
    cmp r8, 255
    jbe @F
    mov r8, -1
@@: mov rax, rcx
    ret
none:
    xor eax, eax
    ret
json_next_str endp

end
