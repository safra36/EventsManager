package main

import (
	"syscall"
	"unsafe"
)

// time.Now's monotonic clock on Windows ticks every ~0.5ms, too coarse for per-call latency, so read QPC directly
var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	qpc      = kernel32.NewProc("QueryPerformanceCounter")
	qpf      = func() float64 {
		var f int64
		kernel32.NewProc("QueryPerformanceFrequency").Call(uintptr(unsafe.Pointer(&f)))
		return float64(f)
	}()
)

func seconds() float64 {
	var c int64
	qpc.Call(uintptr(unsafe.Pointer(&c)))
	return float64(c) / qpf
}
