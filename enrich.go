package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// ipIntel is the threat-actor/malware-family attribution attached to a
// recentItem, sourced from abuse.ch's free, keyless Feodo Tracker and
// ThreatFox blocklists — lists of currently-tracked malware C2
// infrastructure, not general attacker IPs. This honeypot mostly sees
// generic SSH/HTTP scanners, so most IPs will have no match; a match here
// is a genuinely notable finding, not routine noise.
type ipIntel struct {
	Actor  string // malware/family name, e.g. "QakBot", "Cobalt Strike"
	Source string // "feodotracker" or "threatfox"
}

// feedoTrackerURL/threatFoxURL are plain vars (not consts) so tests can
// point them at an httptest.Server without any interface/DI machinery.
var (
	feodoTrackerURL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
	threatFoxURL    = "https://threatfox.abuse.ch/export/json/recent/"
)

// intelHTTPClient is generous on purpose: these fetches run in the
// background refresher, never in the request path.
var intelHTTPClient = &http.Client{Timeout: 15 * time.Second}

// intelStore holds the current merged blocklist snapshot, swapped
// atomically by refreshIntel so lookupIPIntel never blocks on network I/O
// or holds a lock across an HTTP call — it's a plain map read.
var intelStore atomic.Pointer[map[string]ipIntel]

func init() {
	empty := map[string]ipIntel{}
	intelStore.Store(&empty)
}

// lookupIPIntel is an O(1), non-blocking map read — safe to call inline
// from the request path.
func lookupIPIntel(ip string) (ipIntel, bool) {
	m := *intelStore.Load()
	v, ok := m[ip]
	return v, ok
}

type feodoEntry struct {
	IPAddress string `json:"ip_address"`
	Malware   string `json:"malware"`
}

// fetchFeodoTracker parses Feodo Tracker's flat blocklist array.
func fetchFeodoTracker(ctx context.Context) (map[string]ipIntel, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feodoTrackerURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := intelHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("feodotracker: unexpected status %d", resp.StatusCode)
	}

	var entries []feodoEntry
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		return nil, err
	}

	out := make(map[string]ipIntel, len(entries))
	for _, e := range entries {
		if e.IPAddress == "" || e.Malware == "" {
			continue
		}
		out[e.IPAddress] = ipIntel{Actor: e.Malware, Source: "feodotracker"}
	}
	return out, nil
}

type threatFoxEntry struct {
	IOCValue         string `json:"ioc_value"`
	IOCType          string `json:"ioc_type"`
	MalwarePrintable string `json:"malware_printable"`
}

// fetchThreatFox parses ThreatFox's recent-IOC export: an object keyed by
// numeric IOC id, each value an array of one IOC. Only "ip:port" entries
// are kept; the port is discarded.
func fetchThreatFox(ctx context.Context) (map[string]ipIntel, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, threatFoxURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := intelHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("threatfox: unexpected status %d", resp.StatusCode)
	}

	var raw map[string][]threatFoxEntry
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, err
	}

	out := make(map[string]ipIntel)
	for _, group := range raw {
		for _, e := range group {
			if e.IOCType != "ip:port" || e.MalwarePrintable == "" {
				continue
			}
			ip, _, ok := strings.Cut(e.IOCValue, ":")
			if !ok || ip == "" {
				continue
			}
			out[ip] = ipIntel{Actor: e.MalwarePrintable, Source: "threatfox"}
		}
	}
	return out, nil
}

// refreshIntel fetches both feeds, merges them (Feodo Tracker wins on
// overlap — it's the narrower, higher-confidence, single-purpose feed),
// and atomically publishes the merged snapshot. A failed fetch is logged
// and skipped rather than aborting the other feed; if both fail (or both
// return nothing), the previous snapshot keeps serving instead of being
// blanked out.
func refreshIntel(ctx context.Context) {
	fctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	merged := map[string]ipIntel{}
	if tf, err := fetchThreatFox(fctx); err != nil {
		log.Printf("threat intel: threatfox refresh failed: %v", err)
	} else {
		for ip, intel := range tf {
			merged[ip] = intel
		}
	}
	if fd, err := fetchFeodoTracker(fctx); err != nil {
		log.Printf("threat intel: feodotracker refresh failed: %v", err)
	} else {
		for ip, intel := range fd {
			merged[ip] = intel // overwrite ThreatFox on overlap
		}
	}

	if len(merged) == 0 {
		return
	}
	intelStore.Store(&merged)
}

// startIntelRefresher fetches both feeds once in the background (so a
// slow/unreachable abuse.ch never delays server startup) and then keeps
// refreshing every 10 minutes until ctx is canceled.
// ponytail: fixed poll, not push/webhook — both upstream feeds refresh
// every few minutes, this is comfortably inside a staleness budget nobody
// asked to tighten.
func startIntelRefresher(ctx context.Context) {
	go func() {
		refreshIntel(ctx)
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				refreshIntel(ctx)
			}
		}
	}()
}
