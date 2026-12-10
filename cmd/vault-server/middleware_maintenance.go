package main

import (
	"context"
	"log"
	"net/http"
	"strings"
)

type activeRequestContextKey struct{}

type activeRequest struct {
	counted bool
}

func (s *server) maintenanceGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.maintenanceMu.Lock()
		if s.requestsIdle == nil {
			s.requestsIdle = closedSignal()
		}
		if s.maintenance {
			maintenanceFailed := s.maintenanceFailed
			s.maintenanceMu.Unlock()
			w.Header().Set("Retry-After", "60")
			w.Header().Set("Connection", "close")
			if r.URL.Path == "/live" {
				status := http.StatusOK
				if maintenanceFailed {
					status = http.StatusServiceUnavailable
				}
				writeJSON(w, status, map[string]bool{"ok": status == http.StatusOK})
				return
			}
			if r.URL.Path == "/health" || r.URL.Path == "/api/health" {
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "maintenance": true})
				return
			}
			if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/v1/") {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "server is under maintenance"})
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			if err := pageTemplate.ExecuteTemplate(w, "maintenance.gohtml", map[string]string{
				"AppName": s.currentAppName(),
			}); err != nil {
				log.Printf("ERROR: could not render maintenance.gohtml: %v", err)
			}
			return
		}
		if s.activeRequests == 0 {
			s.requestsIdle = make(chan struct{})
		}
		s.activeRequests++
		requestState := &activeRequest{counted: true}
		s.maintenanceMu.Unlock()

		defer s.finishActiveRequest(requestState)
		ctx := context.WithValue(r.Context(), activeRequestContextKey{}, requestState)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *server) finishActiveRequest(requestState *activeRequest) {
	s.maintenanceMu.Lock()
	defer s.maintenanceMu.Unlock()
	if !requestState.counted {
		return
	}
	requestState.counted = false
	s.activeRequests--
	if s.activeRequests == 0 {
		close(s.requestsIdle)
	}
}

func closedSignal() chan struct{} {
	idle := make(chan struct{})
	close(idle)
	return idle
}

func (s *server) beginMaintenance(r *http.Request) {
	s.maintenanceMu.Lock()
	s.maintenance = true
	s.maintenanceFailed = false
	if r != nil {
		requestState, ok := r.Context().Value(activeRequestContextKey{}).(*activeRequest)
		if ok && requestState.counted {
			requestState.counted = false
			s.activeRequests--
			if s.activeRequests == 0 {
				close(s.requestsIdle)
			}
		}
	}
	idle := s.requestsIdle
	s.maintenanceMu.Unlock()
	<-idle
}

func (s *server) endMaintenance() {
	s.maintenanceMu.Lock()
	s.maintenance = false
	s.maintenanceFailed = false
	s.maintenanceMu.Unlock()
}

func (s *server) failMaintenance() {
	s.maintenanceMu.Lock()
	s.maintenanceFailed = true
	s.maintenanceMu.Unlock()
}
