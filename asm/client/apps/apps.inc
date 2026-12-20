; Shared declarations for the client tools (bench, emcli)
include common.inc
include client.inc

externdef g_argc:dword
externdef g_argv:qword
externdef out_mem:proc
externdef out_str:proc
externdef out_i64:proc
externdef out_comma:proc
externdef out_flush:proc
externdef args_parse:proc
