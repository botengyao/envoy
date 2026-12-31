// Measures the CPU time Envoy spends per request as an HTTP/2 to HTTP/2 proxy with nghttp2 and
// oghttp2. Every arm is an Envoy process that stays up for the whole run; the arms take turns in a
// rotating order so that slow drifts of the machine cancel out.
//
//	go run . -reps 9 base-ng=/path/envoy:ng base-og=/path/envoy:og new-og=/path/envoy2:og
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type scenario struct {
	name     string
	path     string
	reqBody  int
	requests int
	respSize int64
}

var scenarios = []scenario{
	{"headers", "/headers", 0, 60000, 0},
	{"unary", "/unary", 256, 50000, 1024},
	{"stream", "/stream", 256, 12000, 6400},
	{"download", "/download", 0, 3000, 1 << 20},
}

const (
	connections = 16
	perConn     = 16
	// Envoy keeps one HTTP/2 connection per endpoint. Several endpoints keep the worker busy, and
	// only then is the CPU time per request comparable: an idle worker reads smaller batches.
	endpoints = 8
)

type arm struct {
	name, binary, codec string
	port                int
	cmd                 *exec.Cmd
	clients             []*http.Client
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func freePort() int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	check(err)
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func startUpstream() []int {
	mega := bytes.Repeat([]byte("d"), 1<<20)
	var n atomic.Uint64
	common := func(w http.ResponseWriter) {
		w.Header().Set("content-type", "application/grpc")
		w.Header().Set("grpc-accept-encoding", "identity,deflate,gzip")
		w.Header().Set("x-response-id", fmt.Sprintf("%016x", n.Add(1)*0x9E3779B97F4A7C15))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/headers", func(w http.ResponseWriter, r *http.Request) { common(w) })
	mux.HandleFunc("/unary", func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Trailer", "grpc-status")
		common(w)
		w.Write(mega[:1024])
		w.Header().Set("grpc-status", "0")
	})
	mux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		common(w)
		for i := 0; i < 100; i++ {
			w.Write(mega[:64])
			w.(http.Flusher).Flush()
		}
	})
	mux.HandleFunc("/download", func(w http.ResponseWriter, r *http.Request) {
		common(w)
		w.Write(mega)
	})
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	var ports []int
	for i := 0; i < endpoints; i++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		check(err)
		go (&http.Server{Handler: mux, Protocols: protocols,
			HTTP2: &http.HTTP2Config{MaxConcurrentStreams: 1000}}).Serve(l)
		ports = append(ports, l.Addr().(*net.TCPAddr).Port)
	}
	return ports
}

const config = `
static_resources:
  listeners:
  - address: {socket_address: {address: 127.0.0.1, port_value: %[1]d}}
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: ingress
          codec_type: HTTP2
          http2_protocol_options: {use_oghttp2_codec: %[3]t}
          route_config:
            virtual_hosts:
            - name: all
              domains: ["*"]
              routes: [{match: {prefix: "/"}, route: {cluster: upstream, timeout: 0s}}]
          http_filters:
          - name: envoy.filters.http.router
            typed_config: {"@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router}
  clusters:
  - name: upstream
    circuit_breakers: {thresholds: [{max_requests: 100000, max_pending_requests: 100000}]}
    typed_extension_protocol_options:
      envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
        "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
        explicit_http_config: {http2_protocol_options: {use_oghttp2_codec: %[3]t}}
    load_assignment:
      cluster_name: upstream
      endpoints: [{lb_endpoints: [%[2]s]}]
`

func (a *arm) start(upstream []int, dir string, id int) {
	var hosts []string
	for _, port := range upstream {
		hosts = append(hosts, fmt.Sprintf(
			"{endpoint: {address: {socket_address: {address: 127.0.0.1, port_value: %d}}}}", port))
	}
	a.port = freePort()
	path := filepath.Join(dir, a.name+".yaml")
	check(os.WriteFile(path, []byte(fmt.Sprintf(config, a.port, strings.Join(hosts, ", "), a.codec == "og")), 0o644))
	a.cmd = exec.Command(a.binary, "-c", path, "--concurrency", "1", "--base-id", strconv.Itoa(4100+id),
		"-l", "info")
	log, err := os.Create(filepath.Join(dir, a.name+".log"))
	check(err)
	a.cmd.Stderr = log
	a.cmd.Stdout = log
	a.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	check(a.cmd.Start())
	for i := 0; ; i++ {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", a.port))
		if err == nil {
			c.Close()
			break
		}
		if i > 200 {
			panic("envoy did not start, see " + log.Name())
		}
		time.Sleep(50 * time.Millisecond)
	}
	for i := 0; i < connections; i++ {
		p := new(http.Protocols)
		p.SetUnencryptedHTTP2(true)
		a.clients = append(a.clients, &http.Client{Transport: &http.Transport{Protocols: p}})
	}
}

// cpu returns the total and the user CPU time of the process from ps, which has a resolution of
// 10 ms.
func (a *arm) cpu() (float64, float64) {
	out, err := exec.Command("ps", "-o", "time=,utime=", "-p", strconv.Itoa(a.cmd.Process.Pid)).Output()
	check(err)
	var seconds [2]float64
	for i, field := range strings.Fields(string(out)) {
		for _, part := range strings.Split(field, ":") {
			v, err := strconv.ParseFloat(part, 64)
			check(err)
			seconds[i] = seconds[i]*60 + v
		}
	}
	return seconds[0], seconds[1]
}

func (a *arm) load(s scenario, requests int) {
	var next atomic.Int64
	var wg sync.WaitGroup
	body := bytes.Repeat([]byte("q"), s.reqBody)
	url := fmt.Sprintf("http://127.0.0.1:%d%s", a.port, s.path)
	for w := 0; w < connections*perConn; w++ {
		wg.Add(1)
		go func(client *http.Client) {
			defer wg.Done()
			for {
				n := next.Add(1)
				if n > int64(requests) {
					return
				}
				method := "GET"
				var reader io.Reader
				if s.reqBody > 0 {
					method = "POST"
					reader = bytes.NewReader(body)
				}
				req, err := http.NewRequest(method, fmt.Sprintf("%s?item=%d&region=us-east-1", url, n), reader)
				check(err)
				id := fmt.Sprintf("%016x", uint64(n)*0x9E3779B97F4A7C15)
				req.Header.Set("content-type", "application/grpc")
				req.Header.Set("te", "trailers")
				req.Header.Set("traceparent", "00-"+id+id+"-00f067aa0ba902b7-01")
				req.Header.Set("x-client-id", id)
				req.Header.Set("authorization", "Bearer eyJhbGciOiJSUzI1NiIsImtpZCI6IjEifQ.eyJzdWIiOiJzcGlmZmUifQ.c2ln")
				resp, err := client.Do(req)
				check(err)
				got, err := io.Copy(io.Discard, resp.Body)
				check(err)
				resp.Body.Close()
				if resp.StatusCode != 200 || got != s.respSize {
					panic(fmt.Sprintf("%s: status %d, %d bytes", a.name, resp.StatusCode, got))
				}
				if s.name == "unary" && resp.Trailer.Get("grpc-status") != "0" {
					panic(a.name + ": trailers missing")
				}
			}
		}(a.clients[w%connections])
	}
	wg.Wait()
}

func median(x []float64) float64 {
	y := append([]float64(nil), x...)
	sort.Float64s(y)
	return (y[(len(y)-1)/2] + y[len(y)/2]) / 2
}

func interval(x []float64) (float64, float64) {
	r := rand.New(rand.NewSource(1))
	m := make([]float64, 4000)
	for i := range m {
		s := make([]float64, len(x))
		for j := range s {
			s[j] = x[r.Intn(len(x))]
		}
		m[i] = median(s)
	}
	sort.Float64s(m)
	return m[100], m[3899]
}

func main() {
	reps := flag.Int("reps", 9, "paired repetitions")
	out := flag.String("out", "", "write raw per-request microseconds as JSON")
	flag.Parse()
	dir, err := os.MkdirTemp("", "oghttp2-e2e")
	check(err)
	upstream := startUpstream()
	var arms []*arm
	defer func() {
		for _, a := range arms {
			a.cmd.Process.Kill()
			a.cmd.Wait()
		}
	}()
	for i, spec := range flag.Args() {
		name, rest, _ := strings.Cut(spec, "=")
		sep := strings.LastIndex(rest, ":")
		a := &arm{name: name, binary: rest[:sep], codec: rest[sep+1:]}
		a.start(upstream, dir, i)
		arms = append(arms, a)
	}
	results := map[string]map[string][]float64{}
	user := map[string]map[string][]float64{}
	busy := map[string]map[string][]float64{}
	for _, s := range scenarios {
		results[s.name] = map[string][]float64{}
		user[s.name] = map[string][]float64{}
		busy[s.name] = map[string][]float64{}
		for _, a := range arms {
			a.load(s, s.requests/10)
		}
	}
	for r := 0; r < *reps; r++ {
		for _, s := range scenarios {
			for i := range arms {
				a := arms[(i+r)%len(arms)]
				total0, user0 := a.cpu()
				start := time.Now()
				a.load(s, s.requests)
				elapsed := time.Since(start).Seconds()
				total1, user1 := a.cpu()
				scale := 1e6 / float64(s.requests)
				results[s.name][a.name] = append(results[s.name][a.name], (total1-total0)*scale)
				user[s.name][a.name] = append(user[s.name][a.name], (user1-user0)*scale)
				busy[s.name][a.name] = append(busy[s.name][a.name], (total1-total0)/elapsed*100)
			}
		}
	}
	report := func(title string, data map[string]map[string][]float64) {
		fmt.Println(title)
		for _, s := range scenarios {
			base := data[s.name][arms[0].name]
			fmt.Printf("  %-9s %s %8.2f us/req", s.name, arms[0].name, median(base))
			for _, a := range arms[1:] {
				ratios := make([]float64, len(base))
				for i, v := range data[s.name][a.name] {
					ratios[i] = (v/base[i] - 1) * 100
				}
				lo, hi := interval(ratios)
				fmt.Printf("  | %s %+.1f%% [%+.1f,%+.1f]", a.name, median(ratios), lo, hi)
			}
			fmt.Println()
		}
	}
	report("user+system", results)
	report("user", user)
	fmt.Println("busy (CPU time / wall time, percent)")
	for _, s := range scenarios {
		fmt.Printf("  %-9s", s.name)
		for _, a := range arms {
			fmt.Printf("  %s %.0f", a.name, median(busy[s.name][a.name]))
		}
		fmt.Println()
	}
	if *out != "" {
		raw, err := json.Marshal(map[string]any{"total": results, "user": user, "busy": busy})
		check(err)
		check(os.WriteFile(*out, raw, 0o644))
	}
}
