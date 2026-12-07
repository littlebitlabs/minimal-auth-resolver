// The stub engine for the gateway end-to-end test. It answers every request
// with the request it received, so the test can see exactly what the gateway
// let through. Test only: it trusts nothing and protects nothing.
package main

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sort"
	"sync/atomic"
)

const listen = ":8080"

// served counts the echoed requests. A refused request must never move it.
var served atomic.Int64

// echo writes the request back as plain text: one fact per line, and one
// line per header value, so a spoofed second value cannot hide.
func echo(w http.ResponseWriter, r *http.Request) {
	body, _ := io.Copy(io.Discard, r.Body)
	fmt.Fprintf(w, "engine: %s %s\n", r.Method, r.URL.RequestURI())
	fmt.Fprintf(w, "served: %d requests\n", served.Add(1))
	fmt.Fprintf(w, "body-bytes: %d\n", body)
	names := make([]string, 0, len(r.Header))
	for name := range r.Header {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		for _, value := range r.Header[name] {
			fmt.Fprintf(w, "%s: %s\n", name, value)
		}
	}
}

// probe is the container healthcheck: the image has no shell or curl.
func probe() {
	resp, err := http.Get("http://127.0.0.1" + listen + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		os.Exit(1)
	}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "-healthz" {
		probe()
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	mux.HandleFunc("/", echo)
	log.Fatal(http.ListenAndServe(listen, mux))
}
