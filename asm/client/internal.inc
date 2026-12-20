; Client library internals: structures, constants and cross-module declarations
include common.inc
include crypto.inc
include client.inc

externdef QueryPerformanceCounter:proc
externdef QueryPerformanceFrequency:proc
externdef getaddrinfo:proc
externdef freeaddrinfo:proc

; ARGIN(n): the n-th (1-based, so 5 = first stack) argument inside an ENTRY procedure
ARGIN macro n
    exitm <[rsp+_fsz+8*_nr+8*n]>
endm

; --- protocol (SPEC 2, 5, 6) ---
T_SUB       equ 1
T_UNSUB     equ 2
T_PUB       equ 3
T_REQ       equ 4
T_RES       equ 5
T_ERR       equ 6
T_CLUSTER   equ 8
T_REDIRECT  equ 9
T_DRAIN     equ 10
HEAD        equ 10
PUB_ID      equ 8
MAX_FRAME   equ 16 * 1024 * 1024
SOCK_BUF    equ 4 * 1024 * 1024
DEF_TIMEOUT equ 10000
DEF_RETRY   equ 1000
DEDUP_WIN   equ 4096
DEDUP_IDLE  equ 60000
MAX_ADV     equ 16
HS_TIMEOUT  equ 10000

; --- I/O ---
RECV_MIN    equ 262144          ; free space guaranteed before each WSARecv
BUF_KEEP    equ 1024 * 1024     ; buffers above this are released once drained
BATCH       equ 256

K_RECV      equ 2
K_SEND      equ 3
K_CONNECT   equ 4

; Overlapped operation; ov must stay first so the dequeued OVERLAPPED* is the COP*
COP struct
    ov          OVERLAPPED <>
    kind        dd ?
    nflags      dd ?
    conn        dq ?
    wb          WSABUF <>
COP ends

; CC.flags
F_CLOSED    equ 1
F_ENDING    equ 2               ; graceful close: flush, half-close, close
F_SENDING   equ 4
F_DIRTY     equ 8
F_READY     equ 10h             ; frames may flow (after the handshake in Noise mode)
F_RECVING   equ 20h
F_SECURE    equ 40h             ; Noise records on this connection
F_DRAINED   equ 80h             ; we sent DRAIN (an old connection after a move)

; Why a connection was opened (CC.purpose)
P_FIRST     equ 0
P_RECONNECT equ 1
P_MOVE      equ 2

; Client connection
CC struct
    sock        dq ?
    rop         COP <>
    sop         COP <>          ; ConnectEx first, then sends
    ibuf        BUF <>          ; plaintext inbound bytes (frames)
    rbuf        BUF <>          ; raw inbound bytes (Noise)
    wq          BUF <>          ; frames queued since the last flush
    sbuf        BUF <>          ; bytes owned by the in-flight WSASend
    soff        dq ?
    need        dq ?            ; size of the partial frame at the front of ibuf
    flags       dd ?
    refs        dd ?
    purpose     dd ?
    _p0         dd ?
    owner       dq ?            ; CLIENT*
    raddr       dq ?            ; zstr "host:port" (owned)
    hs          dq ?            ; Noise handshake state while handshaking
    txcs        dq ?            ; Noise send cipher state
    rxcs        dq ?            ; Noise receive cipher state
    dtimer      BUS_TIMER <>    ; DRAIN fallback close
    dnext       dq ?            ; dirty list
    cnext       dq ?            ; cleanup list, then zombie list
    lprev       dq ?            ; owner's connection list
    lnext       dq ?
CC ends

; Registered handler; topic bytes follow the struct
HENT struct
    hnext       dq ?
    cb          dq ?
    ctx         dq ?
    hash        dd ?
    tlen        dd ?
HENT ends
HBUCKETS    equ 256

; Pending outgoing call; on the client's deadline-ordered list and its rid hash, or on the
; deferred list once settled locally
CALL_ struct
    hnext       dq ?
    prev        dq ?
    next        dq ?
    conn        dq ?
    deadline    dq ?
    cb          dq ?
    ctx         dq ?
    data        dq ?            ; deferred: result bytes (heap or static)
    dlen        dq ?
    rid         dd ?
    status      dd ?
    owned       dd ?            ; data is heap memory
    _p0         dd ?
CALL_ ends

; Dedup state of one publisher
PREC struct
    hnext       dq ?
    pid         dq ?            ; 8-byte publisher id
    top         dd ?
    hit         db ?
    fresh       db ?
    _p0         dw ?
    bits        dd DEDUP_WIN / 32 dup(?)
PREC ends
DBUCKETS    equ 64

; CLIENT.state
S_CONNECTING equ 0
S_READY     equ 1
S_FAILED    equ 2

CLIENT struct
    cur         dq ?            ; current connection or 0
    conns       dq ?            ; every live CC of this client
    state       dd ?
    closed      dd ?
    moving      dd ?
    seq         dd ?
    nextrid     dd ?
    timeout     dd ?
    retry       dd ?
    maxframe    dd ?
    secure      dd ?
    hellolen    dd ?
    pubid       dq ?
    psk         db 32 dup(?)
    hello       db 256 dup(?)   ; u8 idLen || identity
    on_ready    dq ?
    rctx        dq ?
    seeds       dq ?            ; zstr* array
    nseeds      dd ?
    nadv        dd ?
    adv         dq MAX_ADV dup(?)
    order       dq ?            ; shuffled seed indexes for the initial connect (dword array)
    oidx        dd ?
    hcount      dd ?
    htab        dq ?            ; HENT* [HBUCKETS]
    ctab        dq ?            ; CALL_* buckets
    cmask       dd ?
    ccount      dd ?
    chead       dq ?
    ctail       dq ?
    dtab        dq ?            ; PREC* [DBUCKETS]
    dlast       dq ?
    dead        dq ?            ; zstr: broker to avoid on the next reconnect
    sweep       BUS_TIMER <>
    rtimer      BUS_TIMER <>
    dtimer      BUS_TIMER <>
    scratch     BUF <>
    msg         BUS_MSG <>
    nmoves      dq ?
    nreconn     dq ?
    nredir      dq ?
    ndups       dq ?
CLIENT ends

; loop.asm
externdef g_iocp:qword
externdef g_now:qword
externdef g_dirty:qword
externdef g_cleanup:qword
externdef g_zombies:qword
externdef g_deferred:qword
externdef clock_update:proc
externdef rand_u64:proc
externdef mark_dirty:proc
; net.asm
externdef cc_open:proc
externdef cc_recv_done:proc
externdef cc_send_done:proc
externdef cc_connect_done:proc
externdef cc_flush:proc
externdef cc_close:proc
externdef cc_end:proc
externdef cc_cleanup:proc
externdef cc_reap:proc
externdef cc_post_recv:proc
; secure.asm
externdef sec_start:proc
externdef sec_rx:proc
externdef sec_tx:proc
; frame.asm
externdef frame_begin:proc
externdef frame_out:proc
externdef frames_parse:proc
; client.asm
externdef dup_range:proc
externdef invoke_handler:proc
; dispatch.asm
externdef client_frame:proc
; links.asm
externdef links_start:proc
externdef links_fail:proc
externdef links_pick:proc
externdef links_first_next:proc
externdef links_cluster:proc
externdef links_listed:proc
externdef links_move:proc
externdef links_reconnect_later:proc
externdef client_conn_ready:proc
externdef client_conn_closed:proc
; handlers.asm
externdef topic_hash:proc
externdef handler_find:proc
externdef handler_set:proc
externdef handler_del:proc
externdef handlers_subscribe:proc
; calls.asm
externdef calls_init:proc
externdef calls_add:proc
externdef calls_settle:proc
externdef calls_fail_conn:proc
externdef calls_defer:proc
externdef deferred_run:proc
externdef calls_sweep_cb:proc
; dedup.asm
externdef dedup_seen:proc
externdef dedup_sweep_cb:proc
