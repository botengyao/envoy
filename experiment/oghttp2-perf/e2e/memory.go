package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	idleConnections   = 500
	requestsPerIdle   = 40
	waitingStreams    = 2000
	waitingPerChannel = 100
)

var hold = flag.Duration("hold", 0, "how long to keep the streams of -memory open")

// allocated returns the live heap of Envoy, or 0 without the library that reports it.
func (a *arm) allocated() float64 {
	if *preload == "" {
		return 0
	}
	data, err := os.ReadFile(a.heapFile)
	check(err)
	bytes, err := strconv.ParseFloat(strings.TrimSpace(string(data)), 64)
	check(err)
	return bytes
}

// settled waits until the live heap does not change any more.
func (a *arm) settled() float64 {
	last := a.allocated()
	for i := 0; i < 20; i++ {
		time.Sleep(150 * time.Millisecond)
		now := a.allocated()
		if diff := now - last; diff < 4096 && diff > -4096 {
			return now
		}
		last = now
	}
	return last
}

func newClient() *http.Client {
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	return &http.Client{Transport: &http.Transport{Protocols: p}}
}

// idle returns the bytes per downstream connection that has carried some requests and is idle now.
func (a *arm) idle() float64 {
	before := a.settled()
	clients := make([]*http.Client, idleConnections)
	var wg sync.WaitGroup
	for i := range clients {
		clients[i] = newClient()
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < requestsPerIdle; j++ {
				p := headersOnly
				if j%4 == 0 {
					p = browser
				}
				check(p.do(clients[i], a.port, uint64(i*requestsPerIdle+j)))
			}
		}()
	}
	wg.Wait()
	after := a.settled()
	for _, client := range clients {
		client.CloseIdleConnections()
	}
	return (after - before) / idleConnections
}

// waiting returns the bytes per proxied stream that has received its response headers and waits for
// the body, including the streams on both sides and the filters.
func (a *arm) waiting() float64 {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clients := make([]*http.Client, waitingStreams/waitingPerChannel)
	for i := range clients {
		clients[i] = newClient()
		check(headersOnly.do(clients[i], a.port, uint64(i)))
	}
	before := a.settled()
	var wg sync.WaitGroup
	for i := 0; i < waitingStreams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("http://127.0.0.1:%d/wait", a.port), nil)
			check(err)
			for _, h := range grpcRequest(uint64(i)) {
				req.Header.Add(h.name, h.value)
			}
			resp, err := clients[i%len(clients)].Do(req)
			check(err)
			go io.Copy(io.Discard, resp.Body)
		}()
	}
	wg.Wait()
	if *hold > 0 {
		// Time to look at the process with other tools.
		fmt.Println("waiting, envoy has pid", a.cmd.Process.Pid)
		time.Sleep(*hold)
	}
	after := a.settled()
	return (after - before) / waitingStreams
}

func measureMemory(arms []*arm) {
	// The library starts to report after one second.
	time.Sleep(1500 * time.Millisecond)
	for _, c := range []struct {
		name    string
		measure func(*arm) float64
	}{{"idle downstream connection", (*arm).idle}, {"proxied stream that waits", (*arm).waiting}} {
		// The first round fills the caches of the allocator and the pools of Envoy.
		for _, a := range arms {
			c.measure(a)
		}
		base := 0.0
		for i, a := range arms {
			bytes := median([]float64{c.measure(a), c.measure(a), c.measure(a)})
			if i == 0 {
				base = bytes
				fmt.Printf("%-28s %s %.0f bytes", c.name, a.name, bytes)
			} else {
				fmt.Printf("  | %s %.0f bytes, %.2f times less", a.name, bytes, base/bytes)
			}
		}
		fmt.Println()
	}
}
