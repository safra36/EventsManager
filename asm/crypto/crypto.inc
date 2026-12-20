; crypto.inc - public API of the EventsManager assembly crypto module (milestone M2).
; Include from any MASM (ml64) source (EXTERNDEF: only referenced symbols are imported) and link the objects in asm/obj/crypto/ (or asm/obj/crypto.lib)
; plus kernel32.lib and bcrypt.lib.
;
; Calling convention: plain Win64 for every function. Args rcx, rdx, r8, r9, then the stack
; (caller stores the 5th arg at [rsp+32] just before the call, after the 32-byte shadow space; the
; callee sees it at [rsp+40] on entry). Return value in rax.
; Nonvolatile registers (rbx rbp rdi rsi r12-r15 xmm6-xmm15) are preserved. No function keeps
; global state; every function is reentrant / thread-safe as long as callers don't share a context.
; Structs have no alignment requirement (unaligned loads are used throughout); 16-byte alignment
; is recommended for speed. Buffers are byte arrays with no alignment requirement.
; Requires: SHA-NI, AES-NI, PCLMULQDQ, AVX, BMI2 (mulx), ADX (adcx/adox).

; ---------------------------------------------------------------------------------------------
; Struct sizes (opaque unless an offset is documented)
CR_SHA256_CTX_SIZE  EQU 112     ; +0 state, +32 u64 byte count, +48 64-byte block buffer
CR_HMAC_CTX_SIZE    EQU 224     ; +0 inner SHA-256 ctx, +112 outer SHA-256 ctx
CR_GCM_CTX_SIZE     EQU 368     ; +0 AES-256 round keys (15 x 16), +240 GHASH key powers H^1..H^8
CR_NOISE_CS_SIZE    EQU 384     ; transport cipher state: +0 GCM ctx, +368 u64 counter n
CR_NOISE_CS_N       EQU 368     ; offset of the u64 nonce counter in CR_NOISE_CS
CR_NOISE_HS_SIZE    EQU 576     ; handshake state, layout below
CR_NOISE_HS_CK      EQU 0       ; 32-byte chaining key
CR_NOISE_HS_H       EQU 32      ; 32-byte handshake hash (read it after read_m2 / write_m2 = final hash)
CR_NOISE_HS_EPRIV   EQU 64      ; 32-byte local ephemeral private key (as given, unclamped)
CR_NOISE_HS_EPUB    EQU 96      ; 32-byte local ephemeral public key
CR_NOISE_HS_RE      EQU 128     ; 32-byte remote ephemeral public key
CR_NOISE_HS_PSK     EQU 160     ; 32-byte PSK
CR_NOISE_HS_N       EQU 192     ; u64 handshake cipher nonce
CR_NOISE_HS_GCM     EQU 208     ; GCM ctx of the current handshake key k

CR_HASH_LEN         EQU 32
CR_KEY_LEN          EQU 32
CR_TAG_LEN          EQU 16
CR_DH_LEN           EQU 32
CR_RECORD_MAX_PT    EQU 65519   ; max plaintext per record (65535 - 16)
CR_RECORD_OVERHEAD  EQU 18      ; u16be length + 16-byte tag
CR_HS_MSG_LEN       EQU 48      ; handshake message with an empty payload (e.pub || tag)
CR_HS_MSG_MAX       EQU 1024    ; SPEC 3.2: larger handshake messages are rejected

; ---------------------------------------------------------------------------------------------
; SHA-256
; cr_sha256_init(ctx)                         ctx: CR_SHA256_CTX_SIZE bytes
; cr_sha256_update(ctx, data, len)            any len (including 0), any number of calls
; cr_sha256_final(ctx, out32)                 writes the digest; ctx must be re-initialised to reuse
; cr_sha256(data, len, out32)                 one-shot
EXTERNDEF cr_sha256_init:PROC
EXTERNDEF cr_sha256_update:PROC
EXTERNDEF cr_sha256_final:PROC
EXTERNDEF cr_sha256:PROC

; HMAC-SHA256
; cr_hmac_init(ctx, key, keylen)              ctx: CR_HMAC_CTX_SIZE bytes; keys > 64 bytes are hashed
; cr_hmac_update(ctx, data, len)              any number of calls (multi-part, no concatenation)
; cr_hmac_final(ctx, out32)
; cr_hmac(key, keylen, data, len, out32)      one-shot; out32 is the 5th (stack) argument
EXTERNDEF cr_hmac_init:PROC
EXTERNDEF cr_hmac_update:PROC
EXTERNDEF cr_hmac_final:PROC
EXTERNDEF cr_hmac:PROC

; Noise HKDF (SPEC 3.2)
; cr_hkdf(ck32, ikm, ikmlen, out1_32, out2_32, out3_32 or 0)
;   t = HMAC(ck, ikm); out1 = HMAC(t, 01); out2 = HMAC(t, out1 || 02); out3 = HMAC(t, out2 || 03)
;   out3 = 0 -> two outputs. Outputs may alias ck/ikm. Stack args: out2 = 5th, out3 = 6th.
EXTERNDEF cr_hkdf:PROC

; ---------------------------------------------------------------------------------------------
; AES-256-GCM (AES-NI + PCLMULQDQ). One ctx per key; precomputes round keys and H^1..H^8.
; cr_gcm_init(ctx, key32)
; cr_gcm_seal(ctx, n, ad, adlen, pt, ptlen, out) -> rax = ptlen + 16
;   Nonce = 4 zero bytes || u64be n (Noise format). out receives ct || 16-byte tag (ptlen + 16 bytes).
;   out == pt (in place) is allowed; other overlaps are not. ptlen < 2^32 * 16 - 32 (any record size).
; cr_gcm_open(ctx, n, ad, adlen, ct, ctlen, out) -> rax = ctlen - 16 on success, -1 on failure
;   ct includes the trailing tag. ctlen < 16 fails. The tag is checked in constant time. On failure
;   the ptlen bytes of out are zeroed (nothing unauthenticated is left behind). out == ct is allowed.
; cr_gcm_seal_iv / cr_gcm_open_iv(ctx, iv, ivlen, ad, adlen, in, inlen, out)
;   Same, with an arbitrary-length IV (12 bytes = standard J0, otherwise GHASH(IV)). For KATs/interop.
; Stack args, as stored by the caller before the call: 5th = [rsp+32], 6th = [rsp+40], 7th = [rsp+48],
; 8th = [rsp+56] (the callee sees each 8 bytes higher).
EXTERNDEF cr_gcm_init:PROC
EXTERNDEF cr_gcm_seal:PROC
EXTERNDEF cr_gcm_open:PROC
EXTERNDEF cr_gcm_seal_iv:PROC
EXTERNDEF cr_gcm_open_iv:PROC

; ---------------------------------------------------------------------------------------------
; X25519 (RFC 7748). Constant time: Montgomery ladder, mask-based cswap, no secret branches/indexes.
; cr_x25519(out32, scalar32, u32) -> eax = 0, or -1 if the result is all zero (low-order input)
;   scalar is clamped internally (caller's buffer untouched); bit 255 of u is ignored. out may alias.
; cr_x25519_base(out32, scalar32) -> eax as above (never -1 for a clamped scalar). Public key derivation.
EXTERNDEF cr_x25519:PROC
EXTERNDEF cr_x25519_base:PROC

; ---------------------------------------------------------------------------------------------
; Noise_NNpsk0_25519_AESGCM_SHA256 (SPEC 3). Pure computation; caller supplies the ephemeral key.
; Initiator: init -> write_m1 -> read_m2 -> split(initiator=1).
; Responder: init -> read_m1  -> write_m2 -> split(initiator=0).
; cr_noise_init(hs, psk32, prologue, prologuelen, epriv32)
;   hs: CR_NOISE_HS_SIZE bytes. epriv32: 32 random bytes (cr_random); clamped internally.
;   prologue for the broker: "eventsmanager/1" || u8 idLen || identity. Applies psk (MixKeyAndHash).
; cr_noise_write_m1(hs, payload, plen, out) -> rax = 48 + plen          (out: 48 + plen bytes)
; cr_noise_read_m1(hs, msg, mlen, payload_out) -> rax = mlen - 48, or -1 (short / > 1024 / bad tag)
; cr_noise_write_m2(hs, payload, plen, out) -> rax = 48 + plen, or -1 (all-zero DH)
; cr_noise_read_m2(hs, msg, mlen, payload_out) -> rax = mlen - 48, or -1 (short / > 1024 / bad tag / zero DH)
;   payload_out needs mlen - 48 bytes (<= 976). plen <= 976. Broker payloads are empty (msg = 48 bytes);
;   with plen = 0 the payload pointer may be null.
;   After any -1 the hs is dead: close the connection. hs holds secrets: cr_wipe it after split.
; cr_noise_split(hs, initiator, send_cs, recv_cs)
;   send_cs / recv_cs: CR_NOISE_CS_SIZE bytes each, counters start at 0.
EXTERNDEF cr_noise_init:PROC
EXTERNDEF cr_noise_write_m1:PROC
EXTERNDEF cr_noise_read_m1:PROC
EXTERNDEF cr_noise_write_m2:PROC
EXTERNDEF cr_noise_read_m2:PROC
EXTERNDEF cr_noise_split:PROC

; Records (SPEC 3.4): record = u16be(len ct) || ct, ct = AES-256-GCM(k, n++, ad = empty, pt)
; cr_record_seal(cs, pt, ptlen, out) -> rax = ptlen + 18, or -1 if ptlen > 65519
;   out: ptlen + 18 bytes. pt == out + 2 (in place) is allowed.
; cr_record_open(cs, ct, ctlen, out) -> rax = ctlen - 16, or -1 (bad tag / ctlen < 16 / ctlen > 65535)
;   ct = the record body after the u16be length (the caller frames records). out: ctlen - 16 bytes.
;   out == ct allowed. The counter advances only on success; on failure close the connection.
EXTERNDEF cr_record_seal:PROC
EXTERNDEF cr_record_open:PROC

; ---------------------------------------------------------------------------------------------
; Misc
; cr_random(buf, len) -> eax = 0 ok, -1 failure (BCryptGenRandom, system preferred RNG). len < 2^32.
; cr_wipe(buf, len)   zeroes memory (not elided: it's a real call)
EXTERNDEF cr_random:PROC
EXTERNDEF cr_wipe:PROC
