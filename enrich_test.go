package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// withFeodoTrackerURL points feodoTrackerURL at ts for the duration of the
// test and restores the original value on cleanup.
func withFeodoTrackerURL(t *testing.T, ts *httptest.Server) {
	t.Helper()
	orig := feodoTrackerURL
	feodoTrackerURL = ts.URL
	t.Cleanup(func() { feodoTrackerURL = orig })
}

func withThreatFoxURL(t *testing.T, ts *httptest.Server) {
	t.Helper()
	orig := threatFoxURL
	threatFoxURL = ts.URL
	t.Cleanup(func() { threatFoxURL = orig })
}

// withIntelStore seeds intelStore for the duration of the test and
// restores the original snapshot on cleanup.
func withIntelStore(t *testing.T, snapshot map[string]ipIntel) {
	t.Helper()
	orig := intelStore.Load()
	intelStore.Store(&snapshot)
	t.Cleanup(func() { intelStore.Store(orig) })
}

func TestFetchFeodoTracker_ParsesEntries(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`[
			{"ip_address":"50.16.16.211","port":443,"status":"online","hostname":"ec2-50-16-16-211.compute-1.amazonaws.com","as_number":14618,"as_name":"AMAZON-AES","country":"US","first_seen":"2025-12-30 13:56:31","last_online":"2026-03-12","malware":"QakBot"},
			{"ip_address":"162.243.103.246","port":8080,"status":"offline","hostname":null,"as_number":14061,"as_name":"DIGITALOCEAN-ASN","country":"US","first_seen":"2022-06-04 21:24:53","last_online":"2026-03-07","malware":"Emotet"}
		]`))
	}))
	defer ts.Close()
	withFeodoTrackerURL(t, ts)

	got, err := fetchFeodoTracker(context.Background())
	if err != nil {
		t.Fatalf("fetchFeodoTracker: %v", err)
	}
	want := map[string]ipIntel{
		"50.16.16.211":    {Actor: "QakBot", Source: "feodotracker"},
		"162.243.103.246": {Actor: "Emotet", Source: "feodotracker"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d entries, want %d: %+v", len(got), len(want), got)
	}
	for ip, wantIntel := range want {
		if gotIntel, ok := got[ip]; !ok || gotIntel != wantIntel {
			t.Errorf("got[%q] = %+v, ok=%v; want %+v", ip, gotIntel, ok, wantIntel)
		}
	}
}

func TestFetchThreatFox_FiltersToIPPortAndStripsPort(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{
			"223357": [{"ioc_value":"47.95.207.79:443","ioc_type":"ip:port","threat_type":"botnet_cc","malware":"win.cobalt_strike","malware_printable":"Cobalt Strike","confidence_level":100}],
			"238207": [{"ioc_value":"fivepointschiro.com","ioc_type":"domain","threat_type":"botnet_cc","malware":"win.cobalt_strike","malware_printable":"Cobalt Strike","confidence_level":100}]
		}`))
	}))
	defer ts.Close()
	withThreatFoxURL(t, ts)

	got, err := fetchThreatFox(context.Background())
	if err != nil {
		t.Fatalf("fetchThreatFox: %v", err)
	}
	want := map[string]ipIntel{
		"47.95.207.79": {Actor: "Cobalt Strike", Source: "threatfox"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d entries, want %d: %+v", len(got), len(want), got)
	}
	for ip, wantIntel := range want {
		if gotIntel, ok := got[ip]; !ok || gotIntel != wantIntel {
			t.Errorf("got[%q] = %+v, ok=%v; want %+v", ip, gotIntel, ok, wantIntel)
		}
	}
}

func TestRefreshIntel_FeodoWinsOnOverlap(t *testing.T) {
	withIntelStore(t, map[string]ipIntel{})

	tfTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"1": [{"ioc_value":"1.2.3.4:443","ioc_type":"ip:port","malware_printable":"Emotet"}]}`))
	}))
	defer tfTS.Close()
	withThreatFoxURL(t, tfTS)

	feodoTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`[{"ip_address":"1.2.3.4","malware":"Heodo"}]`))
	}))
	defer feodoTS.Close()
	withFeodoTrackerURL(t, feodoTS)

	refreshIntel(context.Background())

	got, ok := lookupIPIntel("1.2.3.4")
	if !ok {
		t.Fatal("lookupIPIntel(1.2.3.4) = _, false; want true")
	}
	want := ipIntel{Actor: "Heodo", Source: "feodotracker"}
	if got != want {
		t.Errorf("lookupIPIntel(1.2.3.4) = %+v, want %+v", got, want)
	}
}

func TestRefreshIntel_KeepsPreviousSnapshotOnTotalFailure(t *testing.T) {
	seeded := ipIntel{Actor: "Sentinel", Source: "feodotracker"}
	withIntelStore(t, map[string]ipIntel{"9.9.9.9": seeded})

	failTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failTS.Close()
	withThreatFoxURL(t, failTS)
	withFeodoTrackerURL(t, failTS)

	refreshIntel(context.Background())

	got, ok := lookupIPIntel("9.9.9.9")
	if !ok || got != seeded {
		t.Errorf("lookupIPIntel(9.9.9.9) = %+v, ok=%v; want %+v, true (snapshot should survive total feed failure)", got, ok, seeded)
	}
}

func TestLookupIPIntel_UnknownIPReturnsFalse(t *testing.T) {
	withIntelStore(t, map[string]ipIntel{"1.1.1.1": {Actor: "Foo", Source: "feodotracker"}})

	if _, ok := lookupIPIntel("2.2.2.2"); ok {
		t.Error("lookupIPIntel(2.2.2.2) = _, true; want false (not in snapshot)")
	}
}
