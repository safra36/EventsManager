; emcli: shared state of the role-based test tool (see emcli.asm for usage)
include apps.inc

MAX_CLIENTS equ 64

externdef g_clients:qword           ; client pointers [MAX_CLIENTS]
externdef g_nclients:dword
externdef g_topic:qword             ; zstr
externdef g_duration:qword          ; ms
externdef g_stop:dword
; emcli.asm helpers
externdef opt_get:proc
externdef opt_num:proc
externdef out_jstr:proc
externdef out_key:proc
externdef out_clients:proc
externdef run_for:proc
externdef linger:proc
externdef say_ready:proc
; roles
externdef role_sub:proc
externdef role_pub:proc
externdef role_handler:proc
externdef role_caller:proc
externdef role_call:proc
externdef role_self:proc
