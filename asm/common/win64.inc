; Win64 ABI helpers shared by every module.
;
; Frame layout created by ENTRY (rsp-relative, valid for the whole body):
;   [rsp+0   .. rsp+31]   shadow space for callees
;   [rsp+32  .. rsp+79]   outgoing stack arguments 5..10 (ARG5..ARG10)
;   [rsp+LOC .. ]         this procedure's locals (size given to ENTRY)
; Use with `name proc frame`, then ENTRY locals, reg, reg...; leave through EXIT
; (any number of times). ENTRY records the pushed registers so EXIT needs no arguments.
; Only the nonvolatile GPRs rbx rbp rsi rdi r12-r15 may be listed.

LOC     equ 80
ARG5    equ 32
ARG6    equ 40
ARG7    equ 48
ARG8    equ 56
ARG9    equ 64
ARG10   equ 72

; Registers are remembered as numbers: text equates would re-expand on the next ENTRY
_REGNUM macro r
    _rc = 0
    ifidni <r>, <rbx>
        _rc = 1
    elseifidni <r>, <rbp>
        _rc = 2
    elseifidni <r>, <rsi>
        _rc = 3
    elseifidni <r>, <rdi>
        _rc = 4
    elseifidni <r>, <r12>
        _rc = 5
    elseifidni <r>, <r13>
        _rc = 6
    elseifidni <r>, <r14>
        _rc = 7
    elseifidni <r>, <r15>
        _rc = 8
    else
        .err <ENTRY: not a nonvolatile register: r>
    endif
endm

_POPNUM macro n
    if n eq 1
        pop rbx
    elseif n eq 2
        pop rbp
    elseif n eq 3
        pop rsi
    elseif n eq 4
        pop rdi
    elseif n eq 5
        pop r12
    elseif n eq 6
        pop r13
    elseif n eq 7
        pop r14
    elseif n eq 8
        pop r15
    endif
endm

ENTRY macro locsize:req, regs:vararg
    _nr = 0
    for r, <regs>
        push r
        .pushreg r
        _nr = _nr + 1
        _REGNUM r
        _rn catstr <_rsv>, %_nr
%       _rn = _rc
    endm
    _fsz = LOC + ((locsize + 15) and (not 15))
    ; entry rsp is 8 mod 16; the pushes plus the frame must restore 16-byte alignment
    if (_nr and 1) eq 0
        _fsz = _fsz + 8
    endif
    sub rsp, _fsz
    .allocstack _fsz
    .endprolog
endm

EXIT macro
    add rsp, _fsz
    _i = _nr
    while _i gt 0
        _rn catstr <_rsv>, %_i
%       _rv = _rn
        _POPNUM %_rv
        _i = _i - 1
    endm
    ret
endm

; xcall: a call that, in DEBUG builds, traps on a misaligned stack at the call site.
; The skip label is macro-local so it can't capture the caller's @F/@B references.
xcall macro target:req
    local aligned
ifdef DEBUG
    test spl, 0Fh
    jz aligned
    int 3
aligned:
endif
    call target
endm
