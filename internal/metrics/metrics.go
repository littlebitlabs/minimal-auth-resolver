// Package metrics counts what the resolver decides and serves the counts in the
// Prometheus text format, with the standard library only. Every label value is
// chosen by this program, never copied from a request, so a caller can neither
// grow the set of series nor put a credential in one.
package metrics

import (
	"bytes"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"time"
)

// buckets are the upper bounds of the latency histogram, in seconds.
var buckets = []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5}

type verdict struct{ rung, reason string }

type histogram struct {
	under []uint64 // requests at or under each bucket
	count uint64
	sum   float64
}

type counter struct {
	name, help string
	read       func() uint64
}

// Metrics is safe for concurrent use. A nil *Metrics counts nothing.
type Metrics struct {
	mu       sync.Mutex
	verdicts map[verdict]uint64
	times    map[string]*histogram // by rung
	counters []counter
}

// New returns an empty set of counts.
func New() *Metrics {
	return &Metrics{verdicts: map[verdict]uint64{}, times: map[string]*histogram{}}
}

// Verify counts one answered verify request.
func (m *Metrics) Verify(rung, reason string, took time.Duration) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.verdicts[verdict{rung, reason}]++
	h := m.times[rung]
	if h == nil {
		h = &histogram{under: make([]uint64, len(buckets))}
		m.times[rung] = h
	}
	h.observe(took.Seconds())
}

func (h *histogram) observe(seconds float64) {
	for i, le := range buckets {
		if seconds <= le {
			h.under[i]++
		}
	}
	h.count++
	h.sum += seconds
}

// Counter adds a count that is kept elsewhere and read at each scrape. Call it
// before serving.
func (m *Metrics) Counter(name, help string, read func() uint64) {
	m.counters = append(m.counters, counter{name, help, read})
}

// ServeHTTP answers a scrape.
func (m *Metrics) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	var b bytes.Buffer // built first, so a slow reader never holds the lock
	m.write(&b)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write(b.Bytes())
}

func (m *Metrics) write(b *bytes.Buffer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.writeVerdicts(b)
	m.writeTimes(b)
	for _, c := range m.counters {
		header(b, c.name, "counter", c.help)
		fmt.Fprintf(b, "%s %d\n", c.name, c.read())
	}
}

func header(b *bytes.Buffer, name, kind, help string) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
}

func (m *Metrics) writeVerdicts(b *bytes.Buffer) {
	const name = "resolver_verifies_total"
	header(b, name, "counter", "Verify requests by rung and outcome (ok, or the refusal reason).")
	keys := make([]verdict, 0, len(m.verdicts))
	for k := range m.verdicts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return keys[i].rung+"\x00"+keys[i].reason < keys[j].rung+"\x00"+keys[j].reason
	})
	for _, k := range keys {
		fmt.Fprintf(b, "%s{rung=%q,reason=%q} %d\n", name, k.rung, k.reason, m.verdicts[k])
	}
}

func (m *Metrics) writeTimes(b *bytes.Buffer) {
	const name = "resolver_verify_duration_seconds"
	header(b, name, "histogram", "Time to answer a verify request, by rung.")
	rungs := make([]string, 0, len(m.times))
	for r := range m.times {
		rungs = append(rungs, r)
	}
	sort.Strings(rungs)
	for _, r := range rungs {
		h := m.times[r]
		for i, le := range buckets {
			fmt.Fprintf(b, "%s_bucket{rung=%q,le=%q} %d\n", name, r, strconv.FormatFloat(le, 'g', -1, 64), h.under[i])
		}
		fmt.Fprintf(b, "%s_bucket{rung=%q,le=\"+Inf\"} %d\n", name, r, h.count)
		fmt.Fprintf(b, "%s_sum{rung=%q} %g\n", name, r, h.sum)
		fmt.Fprintf(b, "%s_count{rung=%q} %d\n", name, r, h.count)
	}
}
