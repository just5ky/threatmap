package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"
)

func newServer(s *store) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /api/summary", s.handleSummary)
	mux.HandleFunc("GET /api/top", s.handleTop)
	mux.HandleFunc("GET /api/recent", s.handleRecent)
	mux.HandleFunc("GET /api/timeseries", s.handleTimeseries)
	mux.Handle("GET /", noDirListing(http.FileServer(http.Dir("public"))))

	limiter := newIPRateLimiter(5, 20) // 5 req/s sustained, burst 20, per client IP
	return withRecover(withSecurityHeaders(limiter.middleware(mux)))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func (s *store) handleHealthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.pool.Ping(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "down"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *store) handleSummary(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	data, err := s.summary(ctx)
	if err != nil {
		log.Printf("summary query failed: %v", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, data)
}

func (s *store) handleTop(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	dimension := r.URL.Query().Get("dimension")
	if dimension == "" {
		dimension = "scenario"
	}
	window := r.URL.Query().Get("window")
	if window == "" {
		window = "24h"
	}
	items, err := s.top(ctx, dimension, window)
	if errors.Is(err, errInvalidParam) {
		writeError(w, http.StatusBadRequest, "dimension must be one of: scenario, country; window must be one of: 24h, 7d, 30d")
		return
	}
	if err != nil {
		log.Printf("top query failed: %v", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"dimension": dimension, "window": window, "items": items})
}

func (s *store) handleRecent(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			limit = n
		}
	}
	items, err := s.recent(ctx, limit)
	if err != nil {
		log.Printf("recent query failed: %v", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *store) handleTimeseries(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	window := r.URL.Query().Get("window")
	if window == "" {
		window = "24h"
	}
	buckets, err := s.timeseries(ctx, window)
	if errors.Is(err, errInvalidParam) {
		writeError(w, http.StatusBadRequest, "window must be one of: 24h, 7d, 30d")
		return
	}
	if err != nil {
		log.Printf("timeseries query failed: %v", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"window": window, "buckets": buckets})
}
