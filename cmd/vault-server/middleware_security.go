package main

import (
	"log"
	"net/http"
	"strings"
)

func (s *server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' https://fonts.googleapis.com 'unsafe-inline'; font-src https://fonts.gstatic.com; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (s *server) hostOriginGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" || r.URL.Path == "/api/health" || r.URL.Path == "/live" {
			next.ServeHTTP(w, r)
			return
		}

		domains, err := loadConfiguredServerDomainsForRequest(r, s.db)
		if err != nil {
			log.Printf("ERROR: could not load allowed request domains: %v", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not validate request host"})
			return
		}
		if len(domains) == 0 {
			next.ServeHTTP(w, r)
			return
		}
		if s.adminName == "" && isSetupTraffic(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		allowedDomains := make(map[string]struct{}, len(domains))
		for _, domain := range domains {
			allowedDomains[domain] = struct{}{}
		}
		host, err := normalizeRequestHost(r.Host)
		if err != nil {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "request host or origin is not allowed"})
			return
		}
		if _, ok := allowedDomains[host]; !ok {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "request host or origin is not allowed"})
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			originHost, err := normalizeOriginHost(origin)
			if err != nil {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "request host or origin is not allowed"})
				return
			}
			if _, ok := allowedDomains[originHost]; !ok {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "request host or origin is not allowed"})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func isSetupTraffic(path string) bool {
	if path == "/" || path == "/setup" || path == "/setup.html" || path == "/v1/setup" ||
		path == "/normalize.css" || path == "/miligram.css" || path == "/admin.css" {
		return true
	}
	return strings.HasPrefix(path, "/v1/setup/") || strings.HasPrefix(path, "/.well-known/acme-challenge/")
}
