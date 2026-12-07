package main

import (
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/metrics"
)

// metricsServer serves GET /metrics, or is nil when RESOLVER_METRICS_LISTEN is
// unset. It has its own listener: the counts are for operators, not for
// whoever can reach the verify port.
func metricsServer(counts *metrics.Metrics) *http.Server {
	addr := os.Getenv("RESOLVER_METRICS_LISTEN")
	if addr == "" {
		return nil
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", counts)
	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
	}
}

// serveAside runs an extra listener. Losing it stops the resolver, as losing the
// main one does.
func serveAside(log *slog.Logger, name string, srv *http.Server) {
	go func() {
		log.Error(name, "err", srv.ListenAndServe())
		os.Exit(1)
	}()
}
