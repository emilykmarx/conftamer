// Toy for contexttrack: a client asks a frontend to /search, and the frontend asks a backend.
// Each [n] marks a line that triggers an event; README.md says what each event logs.
package main

import (
	"context"
	"net"
	"net/http"
	"time"
)

func main() {
	backendLn, _ := net.Listen("tcp", "127.0.0.1:8081")
	go http.Serve(backendLn, http.HandlerFunc(backend))

	http.HandleFunc("/search", search)
	frontendLn, _ := net.Listen("tcp", "127.0.0.1:8080")
	go http.Serve(frontendLn, nil)

	// [1] Request sent, [9] Response received
	resp, err := http.Get("http://127.0.0.1:8080/search?q=go")
	if err != nil {
		panic(err)
	}
	resp.Body.Close()
}

// [2] Request received
// [3] Request routed (to handler installed by "HandleFunc")
func search(w http.ResponseWriter, r *http.Request) {
	// Keeps [2]'s context_id for [4]'s sent request
	ctx, cancel := context.WithTimeout(r.Context(), time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1:8081/backend", nil)
	// [4] Request sent
	// [7] Response received
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	resp.Body.Close()
	// [8] Response sent
	w.WriteHeader(http.StatusOK)
}

// [5] Request received
func backend(w http.ResponseWriter, r *http.Request) {
	// [6] Response sent
	w.WriteHeader(http.StatusOK)
}
