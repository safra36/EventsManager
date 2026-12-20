package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"eventsmanager/bus"
)

const (
	MSGS    = 500000
	CALLS   = 200000
	WINDOW  = 1000
	LATENCY = 10000
)

func comma(n int64) string {
	s := strconv.FormatInt(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func rate(n int, t time.Time) string {
	return comma(int64(math.Round(float64(n) / time.Since(t).Seconds())))
}

func pct(ts []float64) string {
	slices.Sort(ts)
	us := func(q float64) string { return fmt.Sprintf("%.0f", ts[int(float64(len(ts))*q)]*1e6) }
	return fmt.Sprintf("p50 %sµs  p99 %sµs", us(0.5), us(0.99))
}

// Mirrors bench.js, including the 50ms subscribe settle inside the timed window
func pubsub(pub, sub *bus.Client) string {
	var n atomic.Int64
	done := make(chan struct{})
	t := time.Now()
	sub.On("tick", func([]byte) ([]byte, error) {
		if n.Add(1) == MSGS {
			close(done)
		}
		return nil, nil
	})
	time.Sleep(50 * time.Millisecond)
	buf := make([]byte, 0, 16)
	for i := 0; i < MSGS; i++ {
		buf = append(strconv.AppendInt(append(buf[:0], '['), int64(i), 10), ']')
		pub.Emit("tick", buf)
	}
	<-done
	return rate(MSGS, t)
}

func add(a *bus.Client) {
	r, err := a.Call("add", []byte("[1,2]"))
	if err != nil {
		log.Fatal(err)
	}
	var sum int
	if json.Unmarshal(r, &sum) != nil || sum != 3 {
		log.Fatalf("bad result %q", r)
	}
}

func rpc(a *bus.Client) string {
	ts := make([]float64, CALLS)
	var sent atomic.Int64
	var wg sync.WaitGroup
	t := time.Now()
	for range WINDOW {
		wg.Go(func() {
			for {
				i := sent.Add(1) - 1
				if i >= CALLS {
					return
				}
				s := seconds()
				add(a)
				ts[i] = seconds() - s
			}
		})
	}
	wg.Wait()
	return fmt.Sprintf("%s calls/s (%d in flight), under load %s", rate(CALLS, t), WINDOW, pct(ts))
}

func latency(a *bus.Client) string {
	ts := make([]float64, LATENCY)
	for i := range ts {
		t := seconds()
		add(a)
		ts[i] = seconds() - t
	}
	return pct(ts) + " (sequential)"
}

func main() {
	port := flag.Int("port", 4000, "port of an already running server")
	flag.Parse()
	addr := "127.0.0.1:" + strconv.Itoa(*port)
	o := bus.Options{Timeout: 60 * time.Second, Identity: "bench"}
	mode := "plain TCP"
	if h, ok := os.LookupEnv("BUS_PSK"); ok {
		k, err := bus.ParsePSK(h)
		if err != nil {
			log.Fatal("BUS_PSK: ", err)
		}
		o.PSK, mode = k, "Noise PSK"
	}
	a, err := bus.Connect(addr, o)
	if err != nil {
		log.Fatal(err)
	}
	b, err := bus.Connect(addr, o)
	if err != nil {
		log.Fatal(err)
	}
	// Decodes args and encodes the result like the Node handler does
	b.On("add", func(body []byte) ([]byte, error) {
		var x []int
		if err := json.Unmarshal(body, &x); err != nil {
			return nil, err
		}
		return json.Marshal(x[0] + x[1])
	})
	fmt.Printf("go %s, %s msgs, %s calls\n", strings.TrimPrefix(runtime.Version(), "go"), comma(MSGS), comma(CALLS))
	fmt.Printf("\n%s, server on :%d\n", mode, *port)
	fmt.Printf("  pub/sub   %s msg/s\n", pubsub(a, b))
	fmt.Printf("  rpc       %s\n", rpc(a))
	fmt.Printf("  latency   %s\n", latency(a))
	a.Close()
	b.Close()
}
