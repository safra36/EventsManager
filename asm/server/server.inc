; Broker-wide structures, constants and cross-module declarations
include common.inc

; --- protocol (SPEC 2, 6) ---
T_SUB       equ 1
T_UNSUB     equ 2
T_PUB       equ 3
T_REQ       equ 4
T_RES       equ 5
T_ERR       equ 6
T_PEER      equ 7
T_CLUSTER   equ 8
T_REDIRECT  equ 9
T_DRAIN     equ 10
T_LOAD      equ 11
REROUTED    equ 80h
HEAD        equ 10
MAX_FRAME   equ 16 * 1024 * 1024
MAX_BUFFERED equ 64 * 1024 * 1024
PENDING_TTL equ 60000
SWEEP_EVERY equ 15000
DRAIN_TIMEOUT equ 10000
DRAIN_LINGER equ 250
DRAIN_POLL  equ 25
SOCK_BUF    equ 4 * 1024 * 1024

; --- I/O ---
RECV_MIN    equ 32768           ; free space guaranteed before each WSARecv
IBUF_INIT   equ 65536
SBUF_KEEP   equ 1024 * 1024     ; send buffers above this are released once drained
IBUF_KEEP   equ 1024 * 1024     ; receive buffers above this shrink when emptied
ACCEPTS     equ 64              ; AcceptEx calls kept outstanding
BATCH       equ 256             ; completions dequeued per GetQueuedCompletionStatusEx

; Overlapped operation kinds (OP.kind)
K_ACCEPT    equ 1
K_RECV      equ 2
K_SEND      equ 3
K_CONNECT   equ 4               ; ConnectEx of a link this broker dials (uses CONN.sop)
K_RESOLVE   equ 5               ; GetAddrInfoExW of a link address (posted by its callback)

; An overlapped operation; ov must stay first so the dequeued OVERLAPPED* is the OP*
OP struct
    ov          OVERLAPPED <>
    kind        dd ?
    nflags      dd ?            ; in/out flags word for WSARecv
    conn        dq ?            ; owning CONN (or ACCEPTOR)
    wb          WSABUF <>
OP ends

; CONN.flags
F_CLOSED    equ 1               ; socket closed; logical cleanup pending or done
F_ENDING    equ 2               ; graceful close requested: flush, then close
F_SENDING   equ 4               ; a WSASend is in flight (sbuf is owned by the kernel)
F_DIRTY     equ 8               ; on the dirty list
F_DRAINING  equ 10h
F_RELEASED  equ 20h             ; drain released its interest; unsub must not touch local
F_LINK      equ 40h             ; link to another broker (cluster)
F_READY     equ 80h             ; transport ready (after the Noise handshake when encrypted)
F_TIMER     equ 100h            ; on the timer list
F_REDIRECTED equ 200h
F_RECVING   equ 400h            ; a WSARecv is in flight (the receive buffer is owned by the kernel)
F_BROKER    equ 800h            ; Noise: authenticated as `@broker` with the cluster key
F_DUP       equ 1000h           ; cluster: closed as the losing duplicate link (no retry, no unregister)
F_HASLOAD   equ 2000h           ; cluster: link has reported LOAD at least once
F_COUNTED   equ 4000h           ; counted in g_nclients (accepted, not a link)

; Drain phases (CONN.dstate)
D_COVER     equ 0
D_LINGER    equ 1
D_IDLE      equ 2

; One connection (client or broker link).
; Transport hooks: rx_hook(rcx conn) -> eax 0 ok / nonzero close is called after bytes
; land in rbuf and must append plaintext to ibuf (consuming rbuf); tx_hook(rcx conn) -> eax
; must move every queued byte of wq into sbuf (wq.len = 0). Both 0 = plain TCP: receives go
; straight into ibuf and a flush swaps wq with the drained sbuf.
CONN struct
    sock        dq ?
    rop         OP <>           ; receive
    sop         OP <>           ; send
    ibuf        BUF <>          ; plaintext inbound bytes (frames are parsed from here)
    rbuf        BUF <>          ; raw inbound bytes, only used with rx_hook
    wq          BUF <>          ; frames queued since the last flush
    sbuf        BUF <>          ; bytes handed to the in-flight WSASend
    soff        dq ?            ; bytes of sbuf already sent
    need        dq ?            ; size of the partial frame at the front of ibuf, 0 if unknown
    flags       dd ?
    refs        dd ?            ; posted overlapped operations
    topics      dq ?            ; TOPIC* array
    ntopics     dd ?
    ctopics     dd ?
    pend        dd ?            ; pending entries with this conn as `from` or `to`
    dstate      dd ?
    frames_in   dq ?
    bytes_in    dq ?
    frames_out  dq ?
    bytes_out   dq ?
    since       dq ?            ; ms when ready (clients)
    due         dq ?            ; next timer callback (ms), valid with F_TIMER
    deadline    dq ?            ; drain deadline
    tprev       dq ?            ; timer list
    tnext       dq ?
    dnext       dq ?            ; dirty list
    cnext       dq ?            ; cleanup list, then zombie list
    aprev       dq ?            ; all live connections, oldest first
    anext       dq ?
    rx_hook     dq ?
    tx_hook     dq ?
    session     dq ?            ; transport state for the hooks (Noise: NSESS)
    load        dq ?            ; cluster, double: a client's measured load, a link's reported load
    capacity    dq ?            ; cluster, double: a link's reported capacity
    lframes     dq ?            ; cluster: frames_in + frames_out at the last tick
    lbytes      dq ?            ; cluster: bytes_in + bytes_out at the last tick
    peer        dq ?            ; cluster: KNOWN* this link registered as (0 = not registered)
    dialed      dq ?            ; cluster: KNOWN* this broker dialed for this link (0 = accepted)
    hs          dq ?            ; Noise initiator handshake state while dialing a link
CONN ends

; Subscriber list entry; weight/credit drive the weighted pick over links (rank 1)
SUBENT struct
    conn        dq ?
    weight      dd ?
    credit      dd ?
SUBENT ends

; Topic table entry; the name bytes follow the struct
TOPIC struct
    hnext       dq ?
    subs        dq ?            ; SUBENT array
    nsubs       dd ?
    csubs       dd ?
    nlocal      dd ?            ; non-released client subscribers
    rr          dd ?            ; round-robin cursor
    hash        dd ?
    tlen        dd ?
TOPIC ends

; Pending request: broker rid -> origin; also on an age-ordered list for the sweep
PEND struct
    hnext       dq ?
    prev        dq ?
    next        dq ?
    from        dq ?
    to          dq ?
    at          dq ?
    rid         dd ?            ; broker rid
    orig        dd ?            ; requester's rid
PEND ends

; CLIENT_TEST reg: sets ZF (je) when reg is a ready, open, non-link conn. Clobbers eax.
CLIENT_TEST macro reg
    mov eax, [reg].CONN.flags
    and eax, F_READY or F_LINK or F_CLOSED
    cmp eax, F_READY
endm

; Cluster: a broker address this broker knows (cluster.asm). refs counts the conns whose
; peer/dialed point here plus an in-flight resolve; a forgotten entry is freed at refs 0.
KNOWN struct
    next        dq ?
    link        dq ?            ; registered live link (CONN*), 0 = none
    retry_due   dq ?            ; ms of the next dial attempt, 0 = none
    fails       dd ?
    dialing     dd ?
    seed        dd ?
    gone        dd ?            ; forgotten (or a seed not yet learned)
    alen        dd ?
    refs        dd ?
    warned      dd ?            ; the address failure was reported on stderr
    _pad        dd ?
    address     db 256 dup(?)
KNOWN ends

; loop.asm
externdef g_iocp:qword
externdef g_now:qword
externdef g_frames:qword
externdef g_bytes:qword
externdef loop_init:proc
externdef loop_run:proc
externdef loop_attach:proc
externdef clock_update:proc
externdef timer_set:proc
externdef timer_clear:proc
; listen.asm
externdef net_listen:proc
externdef accept_done:proc
externdef accept_rearm:proc
externdef sock_tune:proc
externdef new_socket:proc
; conn.asm
externdef g_conns:qword
externdef g_dirty:qword
externdef g_cleanup:qword
externdef g_zombies:qword
externdef conn_new:proc
externdef conn_ready:proc
externdef conn_out_raw:proc
externdef conn_recv_post:proc
externdef conn_recv_done:proc
externdef conn_send_done:proc
externdef conn_flush:proc
externdef conn_out:proc
externdef conn_close:proc
externdef conn_end:proc
externdef conn_cleanup:proc
externdef conn_uncount:proc
externdef g_nclients:dword
externdef g_maxconn:dword
externdef conn_reap:proc
externdef conn_timer:proc
; frame.asm
externdef frames_parse:proc
externdef frame_err:proc
; route.asm
externdef route:proc
; topics.asm
externdef topics_init:proc
externdef topic_find:proc
externdef topics_sub:proc
externdef topics_unsub:proc
externdef topics_drop_all:proc
externdef topics_release:proc
externdef topics_pick:proc
externdef topics_covered:proc
externdef topics_send_local:proc
; pending.asm
externdef pending_init:proc
externdef pending_add:proc
externdef pending_find:proc
externdef pending_del:proc
externdef pending_sweep:proc
externdef pending_conn_gone:proc
; noise.asm
externdef g_noise:dword
externdef g_psk:byte
externdef g_cpsk:byte
externdef g_has_cpsk:dword
externdef noise_accept:proc
externdef noise_free:proc
; cluster.asm
externdef g_cluster:dword
externdef cluster_config:proc
externdef cluster_start:proc
externdef cluster_poll:proc
externdef cluster_next:proc
externdef cluster_frame:proc
externdef cluster_closed:proc
externdef cluster_interest:proc
externdef cluster_welcome:proc
externdef link_connect_done:proc
externdef resolve_done:proc
externdef known_peer_set:proc
externdef link_ready:proc
externdef send_sub:proc
externdef g_conns_tail:qword
; cluster.asm (used by rebalance.asm)
externdef g_known:qword
externdef g_interval:qword
externdef g_capacity:real8
externdef g_rebalance:dword
; fbuild.asm
externdef fb_begin:proc
externdef fb_add:proc
externdef fb_char:proc
externdef fb_json_str:proc
externdef fb_double:proc
externdef fb_end:proc
; cluster.asm (used by dial.asm)
externdef g_connectex:qword
externdef retry:proc
externdef known_gc:proc
; dial.asm
externdef dial:proc
; announce.asm
externdef g_rng:qword
externdef send_peer:proc
externdef changed:proc
externdef g_self:byte
externdef g_selflen:dword
; rebalance.asm
externdef tick:proc
externdef addr_parse:proc
; noise.asm (initiator)
externdef noise_dial:proc
externdef rec_rx:proc
; drain.asm
externdef drain_start:proc
externdef drain_tick:proc
