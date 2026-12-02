//go:build linux

package main

import (
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// collect — метрики узла Linux: память (/proc/meminfo), load1 (/proc/loadavg), заполнение корневой ФС.
func collect() []sample {
	now := time.Now().UTC()
	var out []sample
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		var total, avail float64
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			v, _ := strconv.ParseFloat(f[1], 64)
			switch f[0] {
			case "MemTotal:":
				total = v
			case "MemAvailable:":
				avail = v
			}
		}
		if total > 0 {
			out = append(out, sample{Metric: "node_memory_used_percent", Value: (total - avail) * 100 / total, At: now})
		}
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			if v, err := strconv.ParseFloat(f[0], 64); err == nil {
				out = append(out, sample{Metric: "node_load1", Value: v, At: now})
			}
		}
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err == nil && st.Blocks > 0 {
		used := float64(st.Blocks-st.Bfree) * 100 / float64(st.Blocks-st.Bfree+st.Bavail)
		out = append(out, sample{Metric: "node_disk_used_percent", Labels: map[string]string{"mount": "/"}, Value: used, At: now})
	}
	return out
}
