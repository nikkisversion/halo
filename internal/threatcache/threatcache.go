package threatcache

import (
	"log"
	"sync"
	"time"

	"github.com/nikkisversion/halo/internal/loadmonitor"
)

// ThreatEvaluator: handles real-time IP reputation and rate-limiting.
type ThreatEvaluator interface {
	Allow(ip string) bool
	LogRequest(ip string)
}

// IPRequestTracker: stores request metrics for a specific IP
type IPRequestTracker struct {
	lastSeen time.Time
	count    int
}

// AdaptiveThreatCache: maintains client request counts and enforces load-based limits
type AdaptiveThreatCache struct {
	mu          sync.RWMutex
	history     map[string]*IPRequestTracker
	maxRequest  int
	windowSize  time.Duration
	loadMonitor loadmonitor.LoadProvider
}

func New(monitor loadmonitor.LoadProvider, maxRequests int, window time.Duration) *AdaptiveThreatCache {
	return &AdaptiveThreatCache{
		mu:          sync.RWMutex{},
		history:     make(map[string]*IPRequestTracker),
		maxRequest:  maxRequests,
		windowSize:  window,
		loadMonitor: monitor,
	}
}

// Allow: evaluates an IP and drops the threshold by 50% if system load > 1.5
func (c *AdaptiveThreatCache) Allow(ip string) bool {

	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()

	tracker, exists := c.history[ip]

	load, err := c.loadMonitor.CurrentLoad()
	effectiveMax := c.maxRequest

	if err != nil || load >= 1.5 {

		// If err is not nil, then this is a
		// fail-Safe Protection: If we cannot read telemetry, protect the system
		// by proactively stepping down traffic capacity to avoid an unmonitored crash.
		// Else, if load >= 1.5, we will enforce a standard Adaptive Degradation
		effectiveMax = effectiveMax / 2
		log.Printf("[WARN] Telemetry extraction failed: %v. Adaptive safety mitigation engaged.\n", err)
	}

	// CAse 1: first time seeing this IP Address
	if !exists {
		c.history[ip] = &IPRequestTracker{
			lastSeen: now,
			count:    1,
		}
		return true
	}

	// Case 2: Sliding window time duration has expired, reset the tracker bucket
	if now.Sub(tracker.lastSeen) > c.windowSize {
		tracker.count = 1
		tracker.lastSeen = now
		return true
	}

	// Case 3: Request limit breached for this window (dynamic or safety threshold)
	if tracker.count >= effectiveMax {
		return false
	}

	// Case 4: within limits, increment counter and update last seen
	tracker.count = tracker.count + 1
	tracker.lastSeen = now

	return true
}

func (c *AdaptiveThreatCache) LogRequest(ip string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	if tracker, exists := c.history[ip]; exists {
		tracker.count++
		tracker.lastSeen = now
	} else {
		c.history[ip] = &IPRequestTracker{
			lastSeen: now,
			count:    1,
		}
	}
}
