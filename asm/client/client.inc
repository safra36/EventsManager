; client.inc - public API of the EventsManager assembly CLIENT library (asm/obj/client.lib).
; Link: client.lib (self-contained: includes the asm/common objects) + crypto.lib +
; kernel32.lib ws2_32.lib mswsock.lib bcrypt.lib. No CRT.
;
; Model: single-threaded, callback based, one IOCP event loop per process shared by every
; client instance. Nothing happens unless the application drives the loop with bus_poll or
; bus_run. All callbacks run on the loop thread from inside bus_poll (or synchronously where
; noted). Callbacks may call any bus_* function EXCEPT bus_poll / bus_run / bus_wait.
;
; Calling convention: plain Win64 (rcx rdx r8 r9, then stack args at [rsp+40], [rsp+48] at the
; call site). Nonvolatile registers are preserved; every function clobbers the volatiles.
; Strings are NUL-terminated (zstr) unless a length is given.

; Kinds in BUS_MSG.kind (= the frame type)
BUS_PUB         equ 3
BUS_REQ         equ 4

; bus_call completion status
BUS_OK          equ 0
BUS_ERROR       equ 1

; Options for bus_open. Zero means the default.
BUS_OPTS struct
    servers     dq ?    ; zstr "host:port[,host:port...]" seed list (required)
    psk         dq ?    ; 32-byte key -> Noise NNpsk0; 0 -> plain TCP
    identity    dq ?    ; zstr Noise identity, <= 255 bytes (default "client")
    timeout     dd ?    ; call timeout ms (default 10000)
    retry       dd ?    ; reconnect base delay ms (default 1000)
    maxframe    dd ?    ; largest accepted inbound frame (default 16 MiB)
    _pad        dd ?
    on_ready    dq ?    ; optional ready(rcx ctx, rdx client, r8d status 0 = connected / 1 = failed)
    ctx         dq ?
BUS_OPTS ends

; A delivered PUB or REQ, passed to handlers. Valid only during the callback.
BUS_MSG struct
    client      dq ?
    kind        dd ?    ; BUS_PUB or BUS_REQ
    tlen        dd ?
    topic       dq ?    ; not NUL-terminated
    body        dq ?    ; PUB: payload after the 8-byte publisher id; REQ: payload
    blen        dq ?
    reply       dq ?    ; REQ: BUF* to append the RES body / ERR message to (starts empty). PUB: 0
BUS_MSG ends

; Application timer (caller-owned memory, must stay valid while armed)
BUS_TIMER struct
    tnext       dq ?
    tprev       dq ?
    due         dq ?
    cb          dq ?    ; cb(rcx arg)
    arg         dq ?
    armed       dd ?
    _pad        dd ?
BUS_TIMER ends

; --- loop ---------------------------------------------------------------------------------
; bus_init() -> eax 0 ok, nonzero on failure. Call once per process before anything else.
; bus_poll(ecx max_wait_ms) - one loop turn: runs due timers and deferred completions, flushes
;   queued output, waits up to max_wait_ms (less if a timer is due sooner; INFINITE allowed)
;   for socket completions and dispatches them, then flushes again.
; bus_run(rcx dword* flag) - polls until [flag] != 0.
; bus_now() -> rax monotonic milliseconds (loop clock, refreshed every turn).
; bus_qpc() -> rax QueryPerformanceCounter ticks; bus_qpf() -> rax ticks per second.
; bus_timer_start(rcx BUS_TIMER*, edx delay_ms, r8 cb, r9 arg) - (re)arms a one-shot timer.
; bus_timer_stop(rcx BUS_TIMER*) - disarms (no-op if not armed).
externdef bus_init:proc
externdef bus_poll:proc
externdef bus_run:proc
externdef bus_now:proc
externdef bus_qpc:proc
externdef bus_qpf:proc
externdef bus_timer_start:proc
externdef bus_timer_stop:proc

; --- client -------------------------------------------------------------------------------
; bus_open(rcx BUS_OPTS*) -> rax client (never 0; a bad option is reported through on_ready /
;   bus_wait). Starts connecting asynchronously: seeds are tried in random order, the first
;   that connects (and completes the handshake) wins. The options struct is copied.
; bus_wait(rcx client) -> eax 0 connected / 1 failed. Polls until the initial connect settles.
; bus_close(rcx client) - flushes and closes; pending calls fail with "disconnected". The
;   client must not be used afterwards (its memory is kept).
; bus_on(rcx client, rdx topic zstr, r8 handler, r9 ctx) - registers (or replaces) the handler
;   for topic and subscribes. handler(rcx ctx, rdx BUS_MSG*) -> eax 0 = RES (reply body = the
;   bytes appended to msg.reply), nonzero = ERR (message = msg.reply). Return value is ignored
;   for PUB. Handlers run synchronously; the reply is sent when the handler returns.
; bus_off(rcx client, rdx topic zstr) - unregisters and unsubscribes.
; bus_emit(rcx client, rdx topic zstr, r8 body, r9 len) - publishes: invokes a local handler
;   for topic synchronously, then sends PUB(seq, topic, pubid || body) if connected (dropped
;   otherwise, like the other implementations).
; bus_call(rcx client, rdx topic zstr, r8 body, r9 len, [rsp+40] cb, [rsp+48] ctx) - RPC.
;   cb(rcx ctx, edx BUS_OK/BUS_ERROR, r8 data, r9 len) is called exactly once, never from inside
;   bus_call: RES body on success; on error the message ("disconnected", "timeout", or the ERR
;   text from the broker/handler, e.g. "no handler for <topic>"). data is valid during cb only.
;   A local handler for topic is called directly (its result is delivered on the next turn).
; bus_broker(rcx client) -> rax zstr "host:port" of the current broker, or 0 if disconnected.
; bus_stats(rcx client, rdx qword[4] out) - moves done, reconnects done, redirects received,
;   duplicates dropped by dedup.
externdef bus_open:proc
externdef bus_wait:proc
externdef bus_close:proc
externdef bus_on:proc
externdef bus_off:proc
externdef bus_emit:proc
externdef bus_call:proc
externdef bus_broker:proc
externdef bus_stats:proc

; --- helpers ------------------------------------------------------------------------------
; bus_parse_psk(rcx hex zstr, rdx out32) -> eax 0 ok, 1 if not exactly 64 hex chars.
; bus_json_ints(rcx ptr, rdx len, r8 qword* out, r9 max) -> rax count, or -1 if the text is
;   not a JSON array of at most max integers (whitespace allowed, values are signed 64-bit).
; bus_fmt_i64(rcx dst, rdx value) -> rax length (signed decimal, no terminator).
externdef bus_parse_psk:proc
externdef bus_json_ints:proc
externdef bus_fmt_i64:proc
