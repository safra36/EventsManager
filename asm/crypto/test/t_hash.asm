; Known-answer tests: SHA-256 (FIPS 180-2 / NIST), HMAC-SHA256 (RFC 4231), Noise HKDF.
OPTION PROC:PRIVATE
INCLUDE ..\crypto.inc

PUBLIC test_hash

EXTERN t_expect:PROC
EXTERN t_scratch:BYTE

.data
m_abc   db "abc"
m_448   db "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
m_896   db "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
m_hi    db "Hi There"
k_jefe  db "Jefe"
m_jefe  db "what do ya want for nothing?"
m_tc6   db "Test Using Larger Than Block-Size Key - Hash Key First"
m_tc7   db "This is a test using a larger than block-size key and a larger than block-size data. The key needs to "
        db "be hashed before being used by the HMAC algorithm."
m_tc7_end LABEL BYTE
k_tc4   db 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25

n_s0    db "sha256 empty", 0
n_s1    db "sha256 abc", 0
n_s2    db "sha256 448-bit", 0
n_s3    db "sha256 896-bit", 0
n_s4    db "sha256 1,000,000 x 'a'", 0
n_s5    db "sha256 multi-part (1,63,64,65,3,127,200,477)", 0
n_h1    db "hmac rfc4231 tc1", 0
n_h2    db "hmac rfc4231 tc2", 0
n_h3    db "hmac rfc4231 tc3", 0
n_h4    db "hmac rfc4231 tc4", 0
n_h6    db "hmac rfc4231 tc6 (131-byte key)", 0
n_h7    db "hmac rfc4231 tc7 (131-byte key, 152-byte data)", 0
n_h7m   db "hmac rfc4231 tc7 multi-part", 0
n_k1    db "hkdf out1", 0
n_k2    db "hkdf out2", 0
n_k3    db "hkdf out3", 0
n_k4    db "hkdf 2-output, out1 aliasing ck", 0

x_s0    db "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", 0
x_s1    db "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 0
x_s2    db "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", 0
x_s3    db "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1", 0
x_s4    db "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0", 0
x_s5    db "1e9bc38cbf860b9ec31918b065f9b52476c549a782e0e7990bed8ce3868d2371", 0
x_h1    db "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", 0
x_h2    db "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", 0
x_h3    db "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe", 0
x_h4    db "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b", 0
x_h6    db "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54", 0
x_h7    db "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2", 0
x_k1    db "8a033d8f64a59526816d12b5c9f11e528dcc9aaba5804159b59db29c0ea1ebd6", 0
x_k2    db "a9e69f18bd88c6201abd00cdb375a41cdfaa5fd72f55c4e13e22a8ecd3be32a8", 0
x_k3    db "becb39ab80c2da5f5024e61b77ecb2bc1fc076d85a63772398a4c2823b60e49c", 0

splits  dq 1, 63, 64, 65, 3, 127, 200, 477

.data?
ALIGN 16
dig     db 32 dup(?)
dig2    db 32 dup(?)
dig3    db 32 dup(?)
ctx     db 256 dup(?)
key     db 131 dup(?)
msg     db 50 dup(?)
ck      db 32 dup(?)

; one-shot SHA-256 of [m, len] compared with hex
SHA_KAT MACRO m, len, nm, hx
        lea     rcx, m
        mov     edx, len
        lea     r8, dig
        call    cr_sha256
        lea     rcx, nm
        lea     rdx, dig
        lea     r8, hx
        call    t_expect
ENDM

; one-shot HMAC with key/data pointers and lengths compared with hex
HMAC_KAT MACRO k, klen, m, mlen, nm, hx
        lea     rcx, k
        mov     edx, klen
        lea     r8, m
        mov     r9d, mlen
        lea     rax, dig
        mov     [rsp+32], rax
        call    cr_hmac
        lea     rcx, nm
        lea     rdx, dig
        lea     r8, hx
        call    t_expect
ENDM

FILLB MACRO buf, val, len
        lea     rdi, buf
        mov     al, val
        mov     ecx, len
        rep stosb
ENDM

.code

test_hash PROC FRAME
        push    rbx
        .pushreg rbx
        push    rsi
        .pushreg rsi
        push    rdi
        .pushreg rdi
        sub     rsp, 64
        .allocstack 64
        .endprolog

        SHA_KAT m_abc, 0, n_s0, x_s0
        SHA_KAT m_abc, 3, n_s1, x_s1
        SHA_KAT m_448, 56, n_s2, x_s2
        SHA_KAT m_896, 112, n_s3, x_s3

        ; 1,000,000 x 'a' fed as 1000 updates of 1000 bytes
        FILLB   t_scratch, 'a', 1000
        lea     rcx, ctx
        call    cr_sha256_init
        mov     ebx, 1000
@@:     lea     rcx, ctx
        lea     rdx, t_scratch
        mov     r8d, 1000
        call    cr_sha256_update
        dec     ebx
        jnz     @B
        lea     rcx, ctx
        lea     rdx, dig
        call    cr_sha256_final
        lea     rcx, n_s4
        lea     rdx, dig
        lea     r8, x_s4
        call    t_expect

        ; pattern[i] = i*7+3, 1000 bytes, absorbed at odd split points
        lea     rdi, t_scratch
        xor     ecx, ecx
@@:     lea     eax, [rcx*8]
        sub     eax, ecx
        add     eax, 3
        mov     [rdi+rcx], al
        inc     ecx
        cmp     ecx, 1000
        jb      @B
        lea     rcx, ctx
        call    cr_sha256_init
        lea     rsi, t_scratch
        xor     ebx, ebx
@@:     lea     rcx, ctx
        mov     rdx, rsi
        lea     rax, splits
        mov     r8, [rax+rbx*8]
        add     rsi, r8
        call    cr_sha256_update
        inc     ebx
        cmp     ebx, 8
        jb      @B
        lea     rcx, ctx
        lea     rdx, dig
        call    cr_sha256_final
        lea     rcx, n_s5
        lea     rdx, dig
        lea     r8, x_s5
        call    t_expect

        FILLB   key, 0bh, 20
        HMAC_KAT key, 20, m_hi, 8, n_h1, x_h1
        HMAC_KAT k_jefe, 4, m_jefe, 28, n_h2, x_h2
        FILLB   key, 0aah, 20
        FILLB   msg, 0ddh, 50
        HMAC_KAT key, 20, msg, 50, n_h3, x_h3
        FILLB   msg, 0cdh, 50
        HMAC_KAT k_tc4, 25, msg, 50, n_h4, x_h4
        FILLB   key, 0aah, 131
        HMAC_KAT key, 131, m_tc6, 54, n_h6, x_h6
        HMAC_KAT key, 131, m_tc7, 152, n_h7, x_h7

        lea     rcx, ctx
        lea     rdx, key
        mov     r8d, 131
        call    cr_hmac_init
        lea     rcx, ctx
        lea     rdx, m_tc7
        mov     r8d, 7
        call    cr_hmac_update
        lea     rcx, ctx
        lea     rdx, m_tc7 + 7
        mov     r8d, 100
        call    cr_hmac_update
        lea     rcx, ctx
        lea     rdx, m_tc7 + 107
        mov     r8d, 45
        call    cr_hmac_update
        lea     rcx, ctx
        lea     rdx, dig
        call    cr_hmac_final
        lea     rcx, n_h7m
        lea     rdx, dig
        lea     r8, x_h7
        call    t_expect

        ; hkdf(ck = 00..1f, ikm = pattern[0..41))
        lea     rdi, ck
        xor     ecx, ecx
@@:     mov     [rdi+rcx], cl
        inc     ecx
        cmp     ecx, 32
        jb      @B
        lea     rcx, ck
        lea     rdx, t_scratch
        mov     r8d, 41
        lea     r9, dig
        lea     rax, dig2
        mov     [rsp+32], rax
        lea     rax, dig3
        mov     [rsp+40], rax
        call    cr_hkdf
        lea     rcx, n_k1
        lea     rdx, dig
        lea     r8, x_k1
        call    t_expect
        lea     rcx, n_k2
        lea     rdx, dig2
        lea     r8, x_k2
        call    t_expect
        lea     rcx, n_k3
        lea     rdx, dig3
        lea     r8, x_k3
        call    t_expect

        ; MixKey-style call: out1 overwrites ck, no third output
        lea     rcx, ck
        lea     rdx, t_scratch
        mov     r8d, 41
        lea     r9, ck
        lea     rax, dig2
        mov     [rsp+32], rax
        mov     qword ptr [rsp+40], 0
        call    cr_hkdf
        lea     rcx, n_k4
        lea     rdx, ck
        lea     r8, x_k1
        call    t_expect

        add     rsp, 64
        pop     rdi
        pop     rsi
        pop     rbx
        ret
test_hash ENDP

END
