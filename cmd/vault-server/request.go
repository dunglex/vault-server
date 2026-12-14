package main

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"
)

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func (s *server) requestIsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	peerIP := net.ParseIP(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		peerIP = net.ParseIP(host)
	}
	if peerIP == nil || !ipInRanges(peerIP, s.trustedProxies) {
		return false
	}
	forwardedProto := strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")
	if len(forwardedProto) == 0 {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(forwardedProto[len(forwardedProto)-1]), "https")
}

func (s *server) clientIP(r *http.Request) string {
	peerIP := net.ParseIP(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		peerIP = net.ParseIP(host)
	}
	if peerIP == nil {
		return r.RemoteAddr
	}
	if !ipInRanges(peerIP, s.trustedProxies) {
		return peerIP.String()
	}

	chain := make([]net.IP, 0)
	for _, part := range strings.Split(r.Header.Get("X-Forwarded-For"), ",") {
		if ip := net.ParseIP(strings.TrimSpace(part)); ip != nil {
			chain = append(chain, ip)
		}
	}
	chain = append(chain, peerIP)
	for i := len(chain) - 1; i >= 0; i-- {
		if !ipInRanges(chain[i], s.trustedProxies) {
			return chain[i].String()
		}
	}
	return peerIP.String()
}

func ipInRanges(ip net.IP, ranges []*net.IPNet) bool {
	for _, network := range ranges {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}
