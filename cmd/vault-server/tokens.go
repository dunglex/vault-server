package main

import (
	"net/http"

	"vault-server/internal/apitoken"
)

func (s *server) newAPITokenHandler() *apitoken.Handler {
	return apitoken.NewHandler(s.db, apitoken.Dependencies{
		Session: func(r *http.Request) (apitoken.Session, bool) {
			session, ok := s.sessionFromRequest(r)
			return apitoken.Session{Username: session.username, Role: session.role}, ok
		},
		IsHTTPS:             s.requestIsHTTPS,
		Audit:               s.recordAuditEvent,
		Actor:               s.auditRequestActor,
		NormalizeMounts:     normalizeSecretMounts,
		EncodeMounts:        encodeSecretMounts,
		DecodeMounts:        decodeSecretMounts,
		RequireActiveMounts: s.requireActiveMounts,
		AllowMounts:         s.allowAPITokenMounts,
		IssueCertificate:    s.issueClientCertificate,
		SaveCertificate:     s.saveClientCertificate,
	})
}

func (s *server) allowAPITokenMounts(w http.ResponseWriter, r *http.Request, mounts []string) bool {
	access, ok := s.webSecretAccessForRequest(w, r)
	if !ok {
		return false
	}
	for _, mount := range mounts {
		if !access.contains(mount) {
			s.recordAuditEvent(r, "create_token", "failure", s.auditRequestActor(r, "web"), "web", "api-token", "scope_denied")
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "token mounts must be within your allowed mounts"})
			return false
		}
	}
	return true
}

func (s *server) createAPIToken(w http.ResponseWriter, r *http.Request) {
	s.newAPITokenHandler().Create(w, r)
}

func (s *server) listAPITokens(w http.ResponseWriter, r *http.Request) {
	s.newAPITokenHandler().List(w, r)
}

func (s *server) revokeAPIToken(w http.ResponseWriter, r *http.Request) {
	s.newAPITokenHandler().Revoke(w, r)
}

func (s *server) operatorOwnsAPIToken(id int64, username string) (bool, error) {
	return s.newAPITokenHandler().OwnsToken(id, username)
}
