//go:build !windows

package main

import "time"

var epoch = time.Now()

func seconds() float64 { return time.Since(epoch).Seconds() }
