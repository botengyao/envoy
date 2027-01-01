package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Only has the time from the scheduler, in nanoseconds. Run envoy under "perf stat" for the others.
func readCounters(pid int) counters {
	tasks, err := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/schedstat", pid))
	check(err)
	var total float64
	for _, task := range tasks {
		data, err := os.ReadFile(task)
		check(err)
		ns, err := strconv.ParseFloat(strings.Fields(string(data))[0], 64)
		check(err)
		total += ns / 1e9
	}
	return counters{seconds: total}
}
