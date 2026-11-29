package main

import (
	"net/http"
	"time"
)

const (
	requestTimeout     = 30 * time.Second
	serverWriteTimeout = requestTimeout + 5*time.Second
)

func (s *server) middleware(handler http.Handler) http.Handler {
	handler = http.MaxBytesHandler(handler, 1<<20)        // Limit incoming request bodies to 1 MiB.
	handler = s.setupLockAPIs(handler)                    // Lock setup APIs after the setup window expires.
	handler = s.apiClientCertificateGuard(handler)        // Enforce client-certificate rules on API requests.
	handler = s.mustChangePasswordGuard(handler)          // Restrict temporary-password sessions to account recovery.
	handler = s.mfaEnrollmentGuard(handler)               // Restrict accounts until required MFA is enrolled.
	handler = s.hostOriginGuard(handler)                  // Allow only configured hosts and origins.
	handler = withRequestTimeout(handler, requestTimeout) // Stop handlers that exceed the request time limit.
	handler = s.maintenanceGate(handler)
	handler = s.securityHeaders(handler) // Add standard security headers to responses.
	handler = withGzipJSONResponses(handler)
	return handler
}

func withRequestTimeout(next http.Handler, timeout time.Duration) http.Handler {
	return http.TimeoutHandler(next, timeout, `{"error":"request timed out"}`)
}
