package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The total comes from the scheduler, in nanoseconds. The user time has a resolution of 10 ms.
func cpuTime(pid int) (float64, float64) {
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
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	check(err)
	fields := strings.Fields(string(data)[strings.LastIndex(string(data), ")")+1:])
	ticks, err := strconv.ParseFloat(fields[11], 64)
	check(err)
	return total, ticks / 100
}
