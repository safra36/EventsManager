; Win32 imports, constants and structures (values from the 10.0.22621.0 SDK headers)

; kernel32
extrn GetStdHandle:proc
extrn WriteFile:proc
extrn ExitProcess:proc
extrn GetCommandLineA:proc
extrn GetEnvironmentVariableA:proc
extrn GetProcessHeap:proc
extrn HeapAlloc:proc
extrn HeapReAlloc:proc
extrn HeapFree:proc
extrn CreateIoCompletionPort:proc
extrn GetQueuedCompletionStatusEx:proc
extrn GetTickCount64:proc
extrn GetModuleHandleA:proc
extrn SetUnhandledExceptionFilter:proc
extrn PostQueuedCompletionStatus:proc
; ws2_32
extrn WSAStartup:proc
extrn WSASocketW:proc
extrn WSAIoctl:proc
extrn WSARecv:proc
extrn WSASend:proc
extrn WSAGetLastError:proc
extrn setsockopt:proc
extrn getsockopt:proc
extrn bind:proc
extrn listen:proc
extrn closesocket:proc
extrn shutdown:proc
extrn GetAddrInfoExW:proc
extrn FreeAddrInfoExW:proc

STD_OUTPUT_HANDLE   equ -11
STD_ERROR_HANDLE    equ -12
HEAP_ZERO_MEMORY    equ 8
INVALID_HANDLE      equ -1
INFINITE            equ 0FFFFFFFFh

AF_INET             equ 2
SOCK_STREAM         equ 1
IPPROTO_TCP         equ 6
SOL_SOCKET          equ 0FFFFh
SO_SNDBUF           equ 1001h
SO_RCVBUF           equ 1002h
SO_LINGER           equ 0080h
SO_UPDATE_ACCEPT_CONTEXT  equ 700Bh
SO_UPDATE_CONNECT_CONTEXT equ 7010h
TCP_NODELAY         equ 1
WSA_FLAG_OVERLAPPED equ 1
SIO_GET_EXTENSION_FUNCTION_POINTER equ 0C8000006h
SOMAXCONN           equ 7FFFFFFFh
SD_SEND             equ 1
SOCKET_ERROR        equ -1
INVALID_SOCKET      equ -1
WSA_IO_PENDING      equ 997
WAIT_TIMEOUT        equ 258

OVERLAPPED struct
    Internal     dq ?
    InternalHigh dq ?
    OffsetLow    dd ?
    OffsetHigh   dd ?
    hEvent       dq ?
OVERLAPPED ends

OVERLAPPED_ENTRY struct
    key          dq ?
    ovl          dq ?
    Internal     dq ?
    nbytes       dd ?
    _pad         dd ?
OVERLAPPED_ENTRY ends

WSABUF struct
    len          dd ?
    _pad         dd ?
    buf          dq ?
WSABUF ends

SOCKADDR_IN struct
    family       dw ?
    port         dw ?
    sin_addr     dd ?
    zero         dq ?
SOCKADDR_IN ends

; ADDRINFOEXW (only the fields used)
AIX_FAMILY          equ 4
AIX_SOCKTYPE        equ 8
AIX_PROTOCOL        equ 12
AIX_ADDR            equ 32
AIX_SIZE            equ 72
NS_ALL              equ 0

; EXCEPTION_RECORD offsets used by the crash reporter
EXC_CODE            equ 0
EXC_ADDRESS         equ 16
