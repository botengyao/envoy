package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const (
	frameData         = 0
	frameHeaders      = 1
	frameReset        = 3
	frameSettings     = 4
	framePing         = 6
	frameGoAway       = 7
	frameWindowUpdate = 8
	endStream         = 1
	endHeaders        = 4
)

// rawConn speaks HTTP/2 frames directly, so that it can do what well-behaved clients do not.
type rawConn struct {
	net.Conn
}

type frame struct {
	kind, flags byte
	stream      uint32
	payload     []byte
}

func dialRaw(port int) *rawConn {
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	check(err)
	r := &rawConn{c}
	_, err = c.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
	check(err)
	r.send(frameSettings, 0, 0, nil)
	return r
}

func (r *rawConn) send(kind, flags byte, stream uint32, payload []byte) error {
	b := make([]byte, 9, 9+len(payload))
	b[0], b[1], b[2] = byte(len(payload)>>16), byte(len(payload)>>8), byte(len(payload))
	b[3], b[4] = kind, flags
	binary.BigEndian.PutUint32(b[5:], stream)
	_, err := r.Write(append(b, payload...))
	return err
}

func (r *rawConn) receive(timeout time.Duration) (*frame, error) {
	r.SetReadDeadline(time.Now().Add(timeout))
	var h [9]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	f := &frame{kind: h[3], flags: h[4], stream: binary.BigEndian.Uint32(h[5:])}
	f.payload = make([]byte, int(h[0])<<16|int(h[1])<<8|int(h[2]))
	if _, err := io.ReadFull(r, f.payload); err != nil {
		return nil, err
	}
	if (f.kind == frameSettings || f.kind == framePing) && f.flags&1 == 0 {
		payload := f.payload
		if f.kind == frameSettings {
			payload = nil
		}
		return f, r.send(f.kind, 1, 0, payload)
	}
	return f, nil
}

// literals encodes header fields without compression.
func literals(fields ...header) (b []byte) {
	for _, f := range fields {
		b = append(b, 0, byte(len(f.name)))
		b = append(b, f.name...)
		b = append(b, byte(len(f.value)))
		b = append(b, f.value...)
	}
	return b
}

func request(method, path string) []header {
	return []header{{":method", method}, {":scheme", "http"}, {":authority", "example.com"},
		{":path", path}}
}

func windowUpdate(n int) []byte {
	return binary.BigEndian.AppendUint32(nil, uint32(n))
}

// envoyproxy/envoy#40821: trailers are lost if the body fills the flow control window exactly. Both
// Envoy and this client use windows of 65535 bytes.
func trailersAtWindowBoundary(a *arm) error {
	for _, size := range []int{1, 16384, 65534, 65535, 65536, 131070, 200000} {
		r := dialRaw(a.port)
		r.send(frameHeaders, endHeaders|endStream, 1,
			literals(request("GET", fmt.Sprintf("/exact?size=%d", size))...))
		body, sinceUpdate, headerBlocks := 0, 0, 0
		for {
			f, err := r.receive(2 * time.Second)
			if err != nil {
				return fmt.Errorf("size %d: %d body bytes, %d header blocks, then %v", size, body, headerBlocks, err)
			}
			if f.stream != 1 {
				continue
			}
			if f.kind == frameReset {
				return fmt.Errorf("size %d: reset after %d body bytes", size, body)
			}
			if f.kind == frameHeaders {
				headerBlocks++
			}
			if f.kind == frameData {
				body += len(f.payload)
				sinceUpdate += len(f.payload)
			}
			if f.flags&endStream != 0 && (f.kind == frameHeaders || f.kind == frameData) {
				break
			}
			// Open the window only when it is exhausted.
			if sinceUpdate == 65535 {
				r.send(frameWindowUpdate, 0, 0, windowUpdate(sinceUpdate))
				r.send(frameWindowUpdate, 0, 1, windowUpdate(sinceUpdate))
				sinceUpdate = 0
			}
		}
		r.Close()
		if body != size || headerBlocks != 2 {
			return fmt.Errorf("size %d: got %d body bytes and %d header blocks", size, body, headerBlocks)
		}
	}
	return nil
}

// envoyproxy/envoy#40085: DATA that arrives after Envoy has reset the stream must still be returned
// to the connection window. Every round times out in Envoy and then sends more DATA on the dead
// stream. Without the fix the 65535-byte connection window runs dry after a few rounds.
func windowAfterReset(a *arm) error {
	r := dialRaw(a.port)
	defer r.Close()
	window := 65535
	chunk := make([]byte, 8000)
	// spend sends one DATA frame, waiting for connection window if needed.
	spend := func(stream uint32) error {
		for window < len(chunk) {
			f, err := r.receive(2 * time.Second)
			if err != nil {
				return fmt.Errorf("stream %d: connection window stuck at %d: %v", stream, window, err)
			}
			if f.kind == frameWindowUpdate && f.stream == 0 {
				window += int(binary.BigEndian.Uint32(f.payload))
			}
		}
		window -= len(chunk)
		return r.send(frameData, 0, stream, chunk)
	}
	for stream := uint32(1); stream < 60; stream += 2 {
		r.send(frameHeaders, endHeaders, stream, literals(request("POST", "/hang")...))
		if err := spend(stream); err != nil {
			return err
		}
		for reset := false; !reset; {
			f, err := r.receive(2 * time.Second)
			if err != nil {
				return fmt.Errorf("stream %d was not reset: %v", stream, err)
			}
			if f.kind == frameWindowUpdate && f.stream == 0 {
				window += int(binary.BigEndian.Uint32(f.payload))
			}
			reset = f.kind == frameReset && f.stream == stream
		}
		for i := 0; i < 2; i++ {
			if err := spend(stream); err != nil {
				return err
			}
		}
	}
	return nil
}

// envoyproxy/envoy#48807 and #48808: malformed pseudo-headers must be rejected.
func malformedPseudoHeaders(a *arm) error {
	good := request("GET", "/headers")
	for _, c := range []struct {
		name   string
		fields []header
	}{
		{"pseudo-header after a regular one", append(append([]header{}, good[:3]...), header{"x-a", "b"}, good[3])},
		{"duplicate :path", append(append([]header{}, good...), header{":path", "/unary"})},
		{"connection header", append(append([]header{}, good...), header{"connection", "close"})},
		{"transfer-encoding", append(append([]header{}, good...), header{"transfer-encoding", "chunked"})},
		{"proxy-connection", append(append([]header{}, good...), header{"proxy-connection", "close"})},
		{"keep-alive", append(append([]header{}, good...), header{"keep-alive", "5"})},
		{"upgrade", append(append([]header{}, good...), header{"upgrade", "h2c"})},
	} {
		r := dialRaw(a.port)
		r.send(frameHeaders, endHeaders|endStream, 1, literals(c.fields...))
		for {
			f, err := r.receive(2 * time.Second)
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				return fmt.Errorf("%s: no reaction", c.name)
			}
			if err != nil || f.kind == frameGoAway || f.kind == frameReset && f.stream == 1 {
				break
			}
			if f.kind == frameHeaders {
				return fmt.Errorf("%s: accepted", c.name)
			}
		}
		r.Close()
	}
	return nil
}

// Reports of streams that stop after a while (istio/istio#57154): random patterns, slow readers and
// cancelled downloads share connections with 65535-byte windows. Every other request has to finish.
func soak(a *arm) error {
	var wg sync.WaitGroup
	var done, cancelled atomic.Int64
	errs := make(chan error, 256)
	mixed := scenarios[len(scenarios)-1]
	stop := time.Now().Add(10 * time.Second)
	for w := 0; w < 128; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			random := rand.New(rand.NewSource(int64(w)))
			client := &http.Client{Transport: a.clients[w%4].Transport, Timeout: 15 * time.Second}
			for time.Now().Before(stop) {
				if random.Intn(5) == 0 {
					resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/download", a.port))
					if err != nil {
						errs <- err
						return
					}
					io.CopyN(io.Discard, resp.Body, int64(random.Intn(200000)))
					time.Sleep(time.Duration(random.Intn(20)) * time.Millisecond)
					resp.Body.Close()
					cancelled.Add(1)
					continue
				}
				if err := mixed.pick(random.Uint64()).do(client, a.port, random.Uint64()); err != nil {
					errs <- err
					return
				}
				done.Add(1)
			}
		}(w)
	}
	wg.Wait()
	select {
	case err := <-errs:
		return fmt.Errorf("after %d requests: %v", done.Load(), err)
	default:
	}
	return nil
}

func verify(a *arm) (string, bool) {
	report := a.name + "\n"
	ok := true
	for _, c := range []struct {
		name string
		run  func(*arm) error
	}{
		{"#40821 trailers at window size", trailersAtWindowBoundary},
		{"#40085 window after reset", windowAfterReset},
		{"#48807 malformed headers", malformedPseudoHeaders},
		{"streams stall under resets", soak},
	} {
		start := time.Now()
		result := "ok"
		if err := c.run(a); err != nil {
			result = "FAIL: " + err.Error()
			ok = false
		}
		report += fmt.Sprintf("  %-32s %4.1fs %s\n", c.name, time.Since(start).Seconds(), result)
	}
	return report, ok
}
