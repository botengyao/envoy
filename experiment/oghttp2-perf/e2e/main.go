// Measures what Envoy spends per request as an HTTP/2 to HTTP/2 proxy with nghttp2 and oghttp2: CPU
// cycles, instructions and CPU time, or the memory of idle connections and open streams. Every arm is
// an Envoy process that stays up for the whole run; the arms take turns in a rotating order so that
// slow drifts of the machine cancel out.
//
// An arm is name=binary:codec, optionally followed by a colon and the runtime guards to turn on.
//
//	go run . -reps 5 base-ng=/path/envoy:ng base-og=/path/envoy:og new-og=/path/envoy2:og:guard
//	go run . -memory ...
//	go run . -verify ...
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"math"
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

const (
	connections = 16
	perConn     = 16
	// Envoy keeps one HTTP/2 connection per endpoint. Several endpoints keep the worker busy, and
	// only then is the CPU time per request comparable: an idle worker reads smaller batches.
	endpoints = 8
)

// counters are totals of a process.
type counters struct{ seconds, cycles, instructions float64 }

type arm struct {
	name, binary, codec string
	guards              string
	port                int
	heapFile            string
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

var preload = flag.String("preload", "", "library with tcmalloc for macOS, see preload.cpp.txt")

// runtimeGuards holds the entries of the static runtime layer.
var runtimeGuards = "      e2e: true\n"

const config = `
layered_runtime:
  layers:
  - name: static
    static_layer:
%[5]sstatic_resources:
  listeners:
  - address: {socket_address: {address: 127.0.0.1, port_value: %[1]d}}
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: ingress
          codec_type: HTTP2
          http2_protocol_options: {use_oghttp2_codec: %[3]t%[4]s}
          route_config:
            virtual_hosts:
            - name: all
              domains: ["*"]
              routes:
              - match: {prefix: "/hang"}
                route: {cluster: upstream, timeout: 0.05s}
              - match: {prefix: "/wait"}
                route: {cluster: upstream, timeout: 0s}
              - match: {prefix: "/"}
                route: {cluster: upstream, timeout: 0s}
          http_filters:
          - name: envoy.filters.http.router
            typed_config: {"@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router}
  clusters:
  - name: upstream
    circuit_breakers: {thresholds: [{max_requests: 100000, max_pending_requests: 100000}]}
    typed_extension_protocol_options:
      envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
        "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
        explicit_http_config: {http2_protocol_options: {use_oghttp2_codec: %[3]t%[4]s}}
    load_assignment:
      cluster_name: upstream
      endpoints: [{lb_endpoints: [%[2]s]}]
`

func (a *arm) start(upstream []int, dir string, id int, windows string) {
	var hosts []string
	for _, port := range upstream {
		hosts = append(hosts, fmt.Sprintf(
			"{endpoint: {address: {socket_address: {address: 127.0.0.1, port_value: %d}}}}", port))
	}
	a.port = freePort()
	a.heapFile = filepath.Join(dir, a.name+".heap")
	path := filepath.Join(dir, a.name+".yaml")
	check(os.WriteFile(path, []byte(fmt.Sprintf(config, a.port, strings.Join(hosts, ", "), a.codec == "og", windows, runtimeGuards+a.guards)), 0o644))
	a.cmd = exec.Command(a.binary, "-c", path, "--concurrency", "1", "--base-id", strconv.Itoa(4100+id),
		"-l", "info")
	log, err := os.Create(filepath.Join(dir, a.name+".log"))
	check(err)
	a.cmd.Stderr = log
	a.cmd.Stdout = log
	a.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if *preload != "" {
		a.cmd.Env = append(os.Environ(), "DYLD_INSERT_LIBRARIES="+*preload, "ALLOCATED_BYTES_FILE="+a.heapFile)
	}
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

func (a *arm) counters() counters { return readCounters(a.cmd.Process.Pid) }

// load sends the requests of a scenario from a fixed number of workers and checks every response.
func (a *arm) load(s scenario, requests int) {
	var next atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < connections*perConn; w++ {
		wg.Add(1)
		go func(client *http.Client) {
			defer wg.Done()
			for {
				n := next.Add(1)
				if n > int64(requests) {
					return
				}
				check(s.pick(uint64(n)).do(client, a.port, uint64(n)))
			}
		}(a.clients[w%connections])
	}
	wg.Wait()
}

// latency sends requests at a fixed rate regardless of the responses and returns the median and the
// 90th percentile in microseconds.
func (a *arm) latency(s scenario, qps int, duration time.Duration) (float64, float64) {
	total := int(duration.Seconds() * float64(qps))
	samples := make([]float64, total)
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < total; i++ {
		due := start.Add(time.Duration(float64(i) / float64(qps) * float64(time.Second)))
		if wait := time.Until(due); wait > 0 {
			time.Sleep(wait)
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sent := time.Now()
			check(s.pick(uint64(i)).do(a.clients[i%connections], a.port, uint64(i)))
			samples[i] = float64(time.Since(sent).Microseconds())
		}(i)
	}
	wg.Wait()
	sort.Float64s(samples)
	return samples[total/2], samples[total*9/10]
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

func reportLatency(arms []*arm, s scenario, qps, reps int) {
	p50 := map[string][]float64{}
	p90 := map[string][]float64{}
	for _, a := range arms {
		a.latency(s, qps, time.Second)
	}
	for r := 0; r < reps; r++ {
		for i := range arms {
			a := arms[(i+r)%len(arms)]
			m, n := a.latency(s, qps, 2*time.Second)
			p50[a.name] = append(p50[a.name], m)
			p90[a.name] = append(p90[a.name], n)
		}
	}
	for _, q := range []struct {
		name string
		data map[string][]float64
	}{{"p50", p50}, {"p90", p90}} {
		base := q.data[arms[0].name]
		fmt.Printf("%-13s %5d qps %s  %s %6.0f us", s.name, qps, q.name, arms[0].name, median(base))
		for _, a := range arms[1:] {
			ratios := make([]float64, len(base))
			for i, v := range q.data[a.name] {
				ratios[i] = (v/base[i] - 1) * 100
			}
			lo, hi := interval(ratios)
			fmt.Printf("  | %s %+.1f%% [%+.1f,%+.1f]", a.name, median(ratios), lo, hi)
		}
		fmt.Println()
	}
}

func main() {
	reps := flag.Int("reps", 9, "paired repetitions")
	out := flag.String("out", "", "write the raw measurements as JSON")
	only := flag.String("only", "", "comma-separated scenarios, all by default")
	qps := flag.String("latency", "", "comma-separated rates; measure latency instead of CPU time")
	verifyOnly := flag.Bool("verify", false, "replay known oghttp2 issues instead of measuring")
	memory := flag.Bool("memory", false, "measure the memory of idle connections and open streams")
	disable := flag.String("disable", "", "comma-separated runtime guards to turn off")
	flag.Parse()
	for _, guard := range strings.Split(*disable, ",") {
		if guard != "" {
			runtimeGuards += fmt.Sprintf("      envoy.reloadable_features.%s: false\n", guard)
		}
	}
	if *only != "" {
		var selected []scenario
		for _, name := range strings.Split(*only, ",") {
			for _, s := range append(pacedScenarios, scenarios...) {
				if s.name == name {
					selected = append(selected, s)
				}
			}
		}
		scenarios = selected
	}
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
	windows := ""
	if *verifyOnly {
		windows = ", initial_stream_window_size: 65535, initial_connection_window_size: 65535" +
			// nghttp2 closes connections that reset too many streams, which the soak does on purpose.
			", stream_reset_burst: 1000000, stream_reset_rate: 1000000"
	}
	for i, spec := range flag.Args() {
		name, rest, _ := strings.Cut(spec, "=")
		parts := strings.Split(rest, ":")
		a := &arm{name: name, binary: parts[0], codec: parts[1]}
		if len(parts) > 2 {
			for _, guard := range strings.Split(parts[2], ",") {
				a.guards += fmt.Sprintf("      envoy.reloadable_features.%s: true\n", guard)
			}
		}
		a.start(upstream, dir, i, windows)
		arms = append(arms, a)
	}
	if *verifyOnly {
		reports := make([]string, len(arms))
		var failed atomic.Bool
		var wg sync.WaitGroup
		for i, a := range arms {
			wg.Add(1)
			go func() {
				defer wg.Done()
				report, ok := verify(a)
				reports[i] = report
				if !ok {
					failed.Store(true)
				}
			}()
		}
		wg.Wait()
		fmt.Print(strings.Join(reports, ""))
		if failed.Load() {
			fmt.Println("VERIFICATION FAILED")
		}
		return
	}
	if *memory {
		measureMemory(arms)
		return
	}
	if *qps != "" {
		for _, s := range scenarios {
			for _, rate := range strings.Split(*qps, ",") {
				r, err := strconv.Atoi(rate)
				check(err)
				reportLatency(arms, s, r, *reps)
			}
		}
		return
	}
	metrics := []struct {
		name, unit string
		get        func(counters) float64
	}{
		{"cycles", "k/req", func(c counters) float64 { return c.cycles / 1e3 }},
		{"instructions", "k/req", func(c counters) float64 { return c.instructions / 1e3 }},
		{"CPU time", "us/req", func(c counters) float64 { return c.seconds * 1e6 }},
	}
	// Metric, scenario and arm.
	results := map[string]map[string]map[string][]float64{}
	busy := map[string]map[string][]float64{}
	for _, m := range metrics {
		results[m.name] = map[string]map[string][]float64{}
		for _, s := range scenarios {
			results[m.name][s.name] = map[string][]float64{}
		}
	}
	for _, s := range scenarios {
		busy[s.name] = map[string][]float64{}
		for _, a := range arms {
			a.load(s, s.requests/10)
		}
	}
	for r := 0; r < *reps; r++ {
		for _, s := range scenarios {
			for i := range arms {
				a := arms[(i+r)%len(arms)]
				before := a.counters()
				start := time.Now()
				a.load(s, s.requests)
				elapsed := time.Since(start).Seconds()
				after := a.counters()
				for _, m := range metrics {
					cost := (m.get(after) - m.get(before)) / float64(s.requests)
					results[m.name][s.name][a.name] = append(results[m.name][s.name][a.name], cost)
				}
				busy[s.name][a.name] = append(busy[s.name][a.name], (after.seconds-before.seconds)/elapsed*100)
			}
		}
	}
	for _, m := range metrics {
		fmt.Printf("%s: how many times cheaper than %s [95%% interval of the median]\n", m.name, arms[0].name)
		total := map[string]float64{}
		for _, s := range scenarios {
			base := results[m.name][s.name][arms[0].name]
			if base[0] == 0 {
				continue
			}
			fmt.Printf("  %-13s %s %8.1f %s", s.name, arms[0].name, median(base), m.unit)
			for _, a := range arms[1:] {
				ratios := make([]float64, len(base))
				for i, v := range results[m.name][s.name][a.name] {
					ratios[i] = base[i] / v
				}
				lo, hi := interval(ratios)
				fmt.Printf("  | %s %.3f [%.3f,%.3f]", a.name, median(ratios), lo, hi)
				total[a.name] += math.Log(median(ratios)) / float64(len(scenarios))
			}
			fmt.Println()
		}
		fmt.Printf("  %-13s %s         ", "geomean", strings.Repeat(" ", len(arms[0].name)+len(m.unit)))
		for _, a := range arms[1:] {
			fmt.Printf("  | %s %.3f              ", a.name, math.Exp(total[a.name]))
		}
		fmt.Println()
	}
	fmt.Println("busy (CPU time / wall time, percent)")
	for _, s := range scenarios {
		fmt.Printf("  %-13s", s.name)
		for _, a := range arms {
			fmt.Printf("  %s %.0f", a.name, median(busy[s.name][a.name]))
		}
		fmt.Println()
	}
	if *out != "" {
		raw, err := json.Marshal(map[string]any{"results": results, "busy": busy})
		check(err)
		check(os.WriteFile(*out, raw, 0o644))
	}
}
