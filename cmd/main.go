package main

import (
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/nikkisversion/halo/internal/loadmonitor"
	"github.com/nikkisversion/halo/internal/proxy"
	"github.com/nikkisversion/halo/internal/threatcache"
)

func main() {
	fmt.Println("Hello from Halo! LFG!")

	log.Println("Booting Halo WAF & Mock Subsystems on i386...")

	// -------------------------------------------------------------------------
	// 1. START MOCK UPSTREAM SERVICE (Background Goroutine)
	// -------------------------------------------------------------------------
	// We bind the backend strictly to 127.0.0.1 (localhost) so it cannot be
	// accessed directly from the outside world—only through our proxy gateway.
	go func() {
		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "Hello from the Upstream! Securely filtered by Halo WAF.\n")
		})

		log.Println("[BACKEND] Mock Upstream Service listening internally on 127.0.0.1:8080")
		if err := http.ListenAndServe("127.0.0.1:8080", mux); err != nil {
			log.Fatalf("Fatal: Mock Backend crashed: %v", err)
		}
	}()

	// delay to allow above goroutine to bind the handler to port 8080
	time.Sleep(50 * time.Millisecond)

	// -------------------------------------------------------------------------
	// 2. INITIALIZE SECURITY & TELEMETRY MODULES
	// -------------------------------------------------------------------------
	monitor := loadmonitor.NewProcLoadMonitor()
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		for range ticker.C {
			monitor.SetCurrentLoad()
		}
	}()

	cache := threatcache.New(monitor, 5, 5*time.Second)

	// Point our gateway to the internal port spun up above
	upstreamURL := "http://127.0.0.1:8080"
	gateway, err := proxy.New(upstreamURL, cache)
	if err != nil {
		log.Fatalf("Fatal: Failed to initialize Proxy Gateway: %v", err)
	}

	// -------------------------------------------------------------------------
	// 3. START THE L7 EDGE EDGE REVERSE PROXY
	// -------------------------------------------------------------------------
	server := &http.Server{
		Addr:         ":80",
		Handler:      gateway,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 10 * time.Second,
	}

	log.Printf("[WAF] Halo Gateway online. Publicly listening on port 80 -> Proxying to %s\n", upstreamURL)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Fatal: Gateway Server failure: %v", err)
	}
}
