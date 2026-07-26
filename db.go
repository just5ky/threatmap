package main

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var errInvalidParam = errors.New("invalid parameter")

type store struct {
	pool  *pgxpool.Pool
	cache ttlCache
}

// ---- tiny in-memory TTL cache. ponytail: process-local only — fine for
// a single-container deployment; if this ever runs with >1 replica,
// swap for a shared cache so replicas don't serve staggered snapshots. ----
type cacheEntry struct {
	expires time.Time
	data    any
}

type ttlCache struct {
	mu sync.Mutex
	m  map[string]cacheEntry
}

func (c *ttlCache) get(key string) (any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[key]
	if !ok || time.Now().After(e.expires) {
		return nil, false
	}
	return e.data, true
}

func (c *ttlCache) set(key string, ttl time.Duration, data any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = make(map[string]cacheEntry)
	}
	c.m[key] = cacheEntry{expires: time.Now().Add(ttl), data: data}
}

type topItem struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

type summaryResult struct {
	AlertsLast24h          int      `json:"alertsLast24h"`
	AlertsLast7d           int      `json:"alertsLast7d"`
	AlertsTotal            int      `json:"alertsTotal"`
	ActiveBans             int      `json:"activeBans"`
	UniqueAttackersLast24h int      `json:"uniqueAttackersLast24h"`
	TopScenarioLast24h     *topItem `json:"topScenarioLast24h"`
	TopCountryLast24h      *topItem `json:"topCountryLast24h"`
}

func (s *store) summary(ctx context.Context) (summaryResult, error) {
	if v, ok := s.cache.get("summary"); ok {
		return v.(summaryResult), nil
	}
	var out summaryResult
	queries := []struct {
		sql string
		dst *int
	}{
		{`SELECT count(*) FROM alerts WHERE created_at > now() - interval '24 hours'`, &out.AlertsLast24h},
		{`SELECT count(*) FROM alerts WHERE created_at > now() - interval '7 days'`, &out.AlertsLast7d},
		{`SELECT count(*) FROM alerts`, &out.AlertsTotal},
		{`SELECT count(*) FROM decisions WHERE until > now()`, &out.ActiveBans},
		{`SELECT count(DISTINCT source_ip) FROM alerts WHERE created_at > now() - interval '24 hours'`, &out.UniqueAttackersLast24h},
	}
	for _, q := range queries {
		if err := s.pool.QueryRow(ctx, q.sql).Scan(q.dst); err != nil {
			return out, err
		}
	}

	var scenario topItem
	err := s.pool.QueryRow(ctx, `SELECT scenario, count(*) FROM alerts
		WHERE created_at > now() - interval '24 hours' AND scenario IS NOT NULL AND scenario != ''
		GROUP BY scenario ORDER BY count(*) DESC LIMIT 1`).Scan(&scenario.Key, &scenario.Count)
	if err == nil {
		out.TopScenarioLast24h = &scenario
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return out, err
	}

	var country topItem
	err = s.pool.QueryRow(ctx, `SELECT source_country, count(*) FROM alerts
		WHERE created_at > now() - interval '24 hours' AND source_country IS NOT NULL AND source_country != ''
		GROUP BY source_country ORDER BY count(*) DESC LIMIT 1`).Scan(&country.Key, &country.Count)
	if err == nil {
		out.TopCountryLast24h = &country
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return out, err
	}

	s.cache.set("summary", 10*time.Second, out)
	return out, nil
}

// topDimensions/topWindows are allowlists: dimension/window are raw query
// params, but `column`/`interval` below can only ever be one of these
// fixed literal values, never attacker-controlled text — that's what
// makes building `column` into the query string safe despite not using a
// placeholder for it (identifiers can't be bound as SQL parameters at
// all; the interval IS bound as $1).
var topDimensions = map[string]string{"scenario": "scenario", "country": "source_country"}
var topWindows = map[string]string{"24h": "24 hours", "7d": "7 days", "30d": "30 days"}

func (s *store) top(ctx context.Context, dimension, window string) ([]topItem, error) {
	column, ok := topDimensions[dimension]
	if !ok {
		return nil, errInvalidParam
	}
	interval, ok := topWindows[window]
	if !ok {
		return nil, errInvalidParam
	}
	cacheKey := "top:" + dimension + ":" + window
	if v, ok := s.cache.get(cacheKey); ok {
		return v.([]topItem), nil
	}

	query := fmt.Sprintf(
		`SELECT %s, count(*) FROM alerts WHERE created_at > now() - $1::interval AND %s IS NOT NULL AND %s != ''
		 GROUP BY %s ORDER BY count(*) DESC LIMIT 10`,
		column, column, column, column,
	)
	rows, err := s.pool.Query(ctx, query, interval)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := []topItem{}
	for rows.Next() {
		var it topItem
		if err := rows.Scan(&it.Key, &it.Count); err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	s.cache.set(cacheKey, 30*time.Second, items)
	return items, nil
}

type recentItem struct {
	ID                int64   `json:"id"`
	CreatedAt         string  `json:"createdAt"`
	Scenario          string  `json:"scenario"`
	SourceIP          string  `json:"sourceIp"`
	SourceCountry     *string `json:"sourceCountry"`
	SourceASName      *string `json:"sourceAsName"`
	Lat               float64 `json:"lat"`
	Lon               float64 `json:"lon"`
	EventsCount       int     `json:"eventsCount"`
	Kind              string  `json:"kind"`
	ThreatActor       *string `json:"threatActor"`
	ThreatIntelSource *string `json:"threatIntelSource"`
}

// recent selects ONLY these ten columns from `alerts` — never `message`,
// `meta`, or `events`, which carry internal target hostnames (e.g.
// pangolin.justsky.in) and internal container IPs.
func (s *store) recent(ctx context.Context, limit int) ([]recentItem, error) {
	if limit < 1 {
		limit = 1
	}
	if limit > 200 {
		limit = 200
	}
	cacheKey := fmt.Sprintf("recent:%d", limit)
	if v, ok := s.cache.get(cacheKey); ok {
		return v.([]recentItem), nil
	}

	rows, err := s.pool.Query(ctx, `
		SELECT id, created_at, scenario, source_ip, source_country, source_as_name,
		       source_latitude, source_longitude, events_count, kind
		FROM alerts
		WHERE source_latitude IS NOT NULL AND source_longitude IS NOT NULL
		ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := []recentItem{}
	for rows.Next() {
		var it recentItem
		var createdAt time.Time
		if err := rows.Scan(&it.ID, &createdAt, &it.Scenario, &it.SourceIP, &it.SourceCountry,
			&it.SourceASName, &it.Lat, &it.Lon, &it.EventsCount, &it.Kind); err != nil {
			return nil, err
		}
		it.CreatedAt = createdAt.UTC().Format(time.RFC3339)
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for i := range items {
		if intel, ok := lookupIPIntel(items[i].SourceIP); ok {
			actor, source := intel.Actor, intel.Source
			items[i].ThreatActor = &actor
			items[i].ThreatIntelSource = &source
		}
	}

	s.cache.set(cacheKey, 10*time.Second, items)
	return items, nil
}

type bucket struct {
	T     string `json:"t"`
	Count int    `json:"count"`
}

func (s *store) timeseries(ctx context.Context, window string) ([]bucket, error) {
	interval, ok := topWindows[window]
	if !ok {
		return nil, errInvalidParam
	}
	granularity, bucketCount := "day", 30
	switch window {
	case "24h":
		granularity, bucketCount = "hour", 24
	case "7d":
		bucketCount = 7
	}
	cacheKey := "timeseries:" + window
	if v, ok := s.cache.get(cacheKey); ok {
		return v.([]bucket), nil
	}

	// date_trunc's first argument is an ordinary text parameter (unlike an
	// identifier), so it can be bound as $1 with no string-building.
	rows, err := s.pool.Query(ctx,
		`SELECT date_trunc($1, created_at) AS bucket, count(*) FROM alerts
		 WHERE created_at > now() - $2::interval GROUP BY bucket ORDER BY bucket`,
		granularity, interval)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	counts := map[string]int{}
	for rows.Next() {
		var t time.Time
		var c int
		if err := rows.Scan(&t, &c); err != nil {
			return nil, err
		}
		counts[t.UTC().Format(time.RFC3339)] = c
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	step := 24 * time.Hour
	if granularity == "hour" {
		step = time.Hour
	}
	now := time.Now().UTC().Truncate(step)
	buckets := make([]bucket, bucketCount)
	for i := range bucketCount {
		t := now.Add(-time.Duration(bucketCount-1-i) * step)
		iso := t.Format(time.RFC3339)
		buckets[i] = bucket{T: iso, Count: counts[iso]}
	}

	s.cache.set(cacheKey, 30*time.Second, buckets)
	return buckets, nil
}
