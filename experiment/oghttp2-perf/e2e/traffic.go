package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

type header struct{ name, value string }

// pattern describes one kind of request. The upstream looks the response up by the request path.
type pattern struct {
	name            string
	requestHeaders  func(n uint64) []header
	requestBytes    int
	requestChunks   int
	responseHeaders func(n uint64) []header
	responseBytes   int
	responseChunks  int
	trailers        bool
	// The time between two response chunks.
	pace time.Duration
}

// scenario sends the patterns in proportion to their weights.
type scenario struct {
	name     string
	requests int
	patterns []*pattern
	weights  []int
}

const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

func text(seed uint64, size int) string {
	b := make([]byte, size)
	for i := range b {
		seed = seed*6364136223846793005 + 1442695040888963407
		b[i] = alphabet[(seed>>33)%uint64(len(alphabet))]
	}
	return string(b)
}

func id(n uint64) string { return fmt.Sprintf("%016x", n*0x9E3779B97F4A7C15) }

var (
	oversized = text(5, 4096)
	cookie    = "session=" + text(2, 400) + "; prefs=" + text(3, 300)
	token     = "Bearer " + text(1, 160)
	csp       = "default-src 'self'; script-src " + text(4, 200)
	fifty     = func() (h []header) {
		for i := 0; i < 50; i++ {
			h = append(h, header{fmt.Sprintf("x-custom-header-%d", i), text(uint64(100+i), 128)})
		}
		return h
	}()
	filler = bytes.Repeat([]byte("d"), 1<<20)
)

func grpcRequest(n uint64) []header {
	return []header{{"content-type", "application/grpc"}, {"te", "trailers"},
		{"traceparent", "00-" + id(n) + id(n) + "-00f067aa0ba902b7-01"}, {"x-client-id", id(n)},
		{"authorization", token}}
}

func grpcResponse(n uint64) []header {
	return []header{{"content-type", "application/grpc"},
		{"grpc-accept-encoding", "identity,deflate,gzip"}, {"x-response-id", id(n)}}
}

func eventStream(n uint64) []header {
	return []header{{"content-type", "text/event-stream"}, {"cache-control", "no-cache"},
		{"x-request-id", id(n)}}
}

func browserRequest(n uint64) []header {
	return []header{
		{"user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"},
		{"accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"},
		{"accept-encoding", "gzip, deflate, br, zstd"}, {"accept-language", "en-US,en;q=0.9"},
		{"cookie", cookie}, {"sec-fetch-dest", "document"}, {"sec-fetch-mode", "navigate"},
		{"sec-fetch-site", "same-origin"},
		{"referer", fmt.Sprintf("https://shop.example.com/category/%d", n%37)}}
}

func browserResponse(n uint64) []header {
	return []header{{"content-type", "text/html; charset=utf-8"},
		{"cache-control", "private, max-age=0, must-revalidate"}, {"etag", `"` + id(n) + `"`},
		{"vary", "Accept-Encoding, Cookie"},
		{"strict-transport-security", "max-age=63072000; includeSubDomains; preload"},
		{"content-security-policy", csp}, {"set-cookie", "session=" + id(n) + "; Path=/; Secure"},
		{"set-cookie", fmt.Sprintf("seen=%d; Path=/", n)}, {"x-frame-options", "SAMEORIGIN"}}
}

func oversizedRequest(uint64) []header {
	return []header{{"content-type", "application/grpc"}, {"te", "trailers"}, {"user-agent", oversized}}
}

func manyHeaders(uint64) []header { return fifty }

var (
	headersOnly  = &pattern{"headers", grpcRequest, 0, 0, grpcResponse, 0, 0, false, 0}
	unary        = &pattern{"unary", grpcRequest, 256, 1, grpcResponse, 1024, 1, true, 0}
	issue40070   = &pattern{"issue_40070", oversizedRequest, 5120, 1, grpcResponse, 5120, 1, true, 0}
	many         = &pattern{"many_headers", manyHeaders, 0, 0, manyHeaders, 0, 0, false, 0}
	browser      = &pattern{"browser", browserRequest, 0, 0, browserResponse, 30000, 2, false, 0}
	serverStream = &pattern{"server_stream", grpcRequest, 256, 1, grpcResponse, 6400, 100, true, 0}
	clientStream = &pattern{"client_stream", grpcRequest, 6400, 100, grpcResponse, 64, 1, true, 0}
	download     = &pattern{"download", grpcRequest, 0, 0, grpcResponse, 1 << 20, 1, false, 0}
	upload       = &pattern{"upload", grpcRequest, 1 << 20, 1, grpcResponse, 0, 0, false, 0}
	// A model that streams its answer as server-sent events, 100 tokens a second.
	tokens = &pattern{"tokens", grpcRequest, 2048, 1, eventStream, 9000, 50, false, 10 * time.Millisecond}
	// Only used to verify issues, see verify.go.
	exactWindow = &pattern{"exact", grpcRequest, 0, 0, grpcResponse, 0, 1, true, 0}

	patterns = map[string]*pattern{}

	scenarios = []scenario{
		{"headers", 30000, []*pattern{headersOnly}, []int{1}},
		{"unary", 20000, []*pattern{unary}, []int{1}},
		{"issue_40070", 12000, []*pattern{issue40070}, []int{1}},
		{"many_headers", 8000, []*pattern{many}, []int{1}},
		{"browser", 12000, []*pattern{browser}, []int{1}},
		{"server_stream", 4000, []*pattern{serverStream}, []int{1}},
		{"client_stream", 4000, []*pattern{clientStream}, []int{1}},
		{"download", 1000, []*pattern{download}, []int{1}},
		{"upload", 800, []*pattern{upload}, []int{1}},
		{"mixed", 12000, []*pattern{unary, headersOnly, browser, issue40070, many, serverStream, clientStream, download, upload},
			[]int{40, 20, 15, 8, 5, 5, 4, 2, 1}},
	}

	// Only run if asked for with -only, as they do not keep the proxy busy.
	pacedScenarios = []scenario{{"tokens", 1024, []*pattern{tokens}, []int{1}}}
)

func init() {
	for _, p := range []*pattern{headersOnly, unary, issue40070, many, browser, serverStream,
		clientStream, download, upload, tokens, exactWindow} {
		patterns[p.name] = p
	}
}

func (s scenario) pick(n uint64) *pattern {
	total := 0
	for _, w := range s.weights {
		total += w
	}
	r := int((n * 0x9E3779B97F4A7C15 >> 33) % uint64(total))
	for i, w := range s.weights {
		if r < w {
			return s.patterns[i]
		}
		r -= w
	}
	panic("unreachable")
}

// chunkReader returns the body in small pieces, each of which becomes a DATA frame.
type chunkReader struct{ chunk, left int }

func (r *chunkReader) Read(b []byte) (int, error) {
	if r.left == 0 {
		return 0, io.EOF
	}
	n := copy(b, filler[:min(r.chunk, r.left)])
	r.left -= n
	return n, nil
}

func (p *pattern) do(client *http.Client, port int, n uint64) error {
	method := "GET"
	var body io.Reader
	if p.requestBytes > 0 {
		method = "POST"
		body = &chunkReader{p.requestBytes / p.requestChunks, p.requestBytes}
	}
	req, err := http.NewRequest(method,
		fmt.Sprintf("http://127.0.0.1:%d/%s?item=%d&region=us-east-1", port, p.name, n), body)
	if err != nil {
		return err
	}
	for _, h := range p.requestHeaders(n) {
		req.Header.Add(h.name, h.value)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	got, err := io.Copy(io.Discard, resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 || got != int64(p.responseBytes) {
		return fmt.Errorf("%s: status %d, %d bytes", p.name, resp.StatusCode, got)
	}
	if p.trailers && resp.Trailer.Get("grpc-status") != "0" {
		return fmt.Errorf("%s: trailers missing", p.name)
	}
	if received := resp.Header.Get("x-request-bytes"); received != strconv.Itoa(p.requestBytes) {
		return fmt.Errorf("%s: upstream received %s bytes", p.name, received)
	}
	return nil
}

func startUpstream() []int {
	var n atomic.Uint64
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		if name == "hang" {
			time.Sleep(time.Second)
			return
		}
		if name == "wait" {
			w.Header().Set("x-response-id", "waiting")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		p := patterns[name]
		if p == nil {
			w.WriteHeader(404)
			return
		}
		responseBytes := p.responseBytes
		if p == exactWindow {
			responseBytes, _ = strconv.Atoi(r.URL.Query().Get("size"))
		}
		received, _ := io.Copy(io.Discard, r.Body)
		if p.trailers {
			w.Header().Set("Trailer", "grpc-status")
		}
		for _, h := range p.responseHeaders(n.Add(1)) {
			w.Header().Add(h.name, h.value)
		}
		w.Header().Set("x-request-bytes", strconv.FormatInt(received, 10))
		for i := 0; i < p.responseChunks; i++ {
			w.Write(filler[:responseBytes/p.responseChunks])
			if p.responseChunks > 2 {
				w.(http.Flusher).Flush()
			}
			time.Sleep(p.pace)
		}
		if p.trailers {
			w.Header().Set("grpc-status", "0")
		}
	})
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	var ports []int
	for i := 0; i < endpoints; i++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		check(err)
		go (&http.Server{Handler: handler, Protocols: protocols,
			HTTP2: &http.HTTP2Config{MaxConcurrentStreams: 1000}}).Serve(l)
		ports = append(ports, l.Addr().(*net.TCPAddr).Port)
	}
	return ports
}
