package proxy

import (
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
)

// ThreatEvaluator: interfaces the rate-limiting and reputation subsystem
type ThreatEvaluator interface {
	Allow(ip string) bool
}

// ProxyGateway: wraps Go's native reverse proxy engine and binds the security layer
type ProxyGateway struct {
	proxy       *httputil.ReverseProxy
	threatCache ThreatEvaluator
}

// New: configures the proxy gateway pointing to an upstream target service
func New(targetURL string, cache ThreatEvaluator) (*ProxyGateway, error) {

	target, err := url.Parse(targetURL)
	if err != nil {
		return nil, err
	}

	rp := httputil.NewSingleHostReverseProxy(target)

	return &ProxyGateway{
		proxy:       rp,
		threatCache: cache,
	}, nil
}

// ServeHTTP: acts as the L7 gateway entry point, intercepting traffic before forwarding.
func (pg *ProxyGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {

	// extract the client's IP address
	clientIP := extractIP(r.RemoteAddr)

	if !pg.threatCache.Allow(clientIP) {

		// no physical disk logging footprint, stream to stdout
		log.Printf("[BLOCK] IP: %s - Rate Limit Engaged (Load Mitigation Active)\n", clientIP)

		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("429 Too Many Requests: Server under heavy load or rate limit exceeded.\n"))
		return
	}

	pg.proxy.ServeHTTP(w, r)

}

// extractIP strips out TCP ports to isolate the raw client IP address
func extractIP(remoteAddr string) string {
	// remote address is of the form ip:port, we need to extract the ip
	if idx := strings.LastIndex(remoteAddr, ":"); idx != -1 {
		return remoteAddr[:idx]
	}
	return remoteAddr
}
