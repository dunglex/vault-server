package main

import (
	"database/sql"
	"errors"
	"log"
	"net/http"
	"strings"
)

func (s *server) mustChangePasswordGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, ok := s.sessionFromRequest(r)
		if !ok || !session.mustChangePassword || allowedPasswordChangeRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/v1/") {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":                "password change is required",
				"must_change_password": true,
				"change_password_url":  "/account.html?password=required",
			})
			return
		}
		http.Redirect(w, r, "/account.html?password=required", http.StatusSeeOther)
	})
}

func allowedPasswordChangeRequest(r *http.Request) bool {
	if r.Method == http.MethodGet {
		switch r.URL.Path {
		case "/account", "/account.html", "/v1/session", "/normalize.css", "/miligram.css", "/admin.css", "/qrcode.js":
			return true
		}
	}
	if r.Method == http.MethodPost {
		switch r.URL.Path {
		case "/v1/account/password", "/v1/auth/logout":
			return true
		}
	}
	return false
}

func (s *server) mfaEnrollmentGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" || r.URL.Path == "/api/health" || r.URL.Path == "/live" {
			next.ServeHTTP(w, r)
			return
		}
		session, ok := s.sessionFromRequest(r)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		var totpEnabled int
		db := s.accountDatabase(session.role)
		if db == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		_, err := measureDBQuery(r, func() (struct{}, error) {
			return struct{}{}, db.QueryRow(
				"SELECT totp_enabled FROM accounts WHERE username = ?",
				session.username,
			).Scan(&totpEnabled)
		})
		if err != nil {
			log.Printf("ERROR: could not read MFA enrollment state: %v", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify MFA enrollment"})
			return
		}
		if totpEnabled == 1 {
			next.ServeHTTP(w, r)
			return
		}
		enforced, err := s.mfaEnforcementEnabledForRequest(r)
		if err != nil {
			log.Printf("ERROR: could not read MFA enforcement setting: %v", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify MFA enforcement"})
			return
		}
		if !enforced || allowedMFAEnrollmentRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/v1/") {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":              "MFA setup is required",
				"requires_mfa_setup": true,
				"setup_url":          "/account.html?mfa=required",
			})
			return
		}
		http.Redirect(w, r, "/account.html?mfa=required", http.StatusSeeOther)
	})
}

func allowedMFAEnrollmentRequest(r *http.Request) bool {
	if r.Method == http.MethodGet {
		switch r.URL.Path {
		case "/account", "/account.html", "/normalize.css", "/miligram.css", "/admin.css", "/qrcode.js":
			return true
		case "/v1/session", "/v1/account/totp":
			return true
		}
	}
	if r.Method == http.MethodPost {
		switch r.URL.Path {
		case "/v1/auth/logout", "/v1/account/password", "/v1/account/totp/setup", "/v1/account/totp/enable":
			return true
		}
	}
	return false
}

func (s *server) setupLockAPIs(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isAPI := strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/v1/")
		if isAPI && s.adminName == "" && s.setupLocked() {
			writeJSON(w, http.StatusLocked, map[string]string{"error": "setup window expired"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) apiClientCertificateGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/api/health" {
			next.ServeHTTP(w, r)
			return
		}
		enforced, err := s.mtlsSettingsForRequest(r)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read mTLS settings"})
			return
		}
		if !enforced {
			next.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("X-Vault-Backup-Protocol") != "client-cert-v1" {
			writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "upgrade vault-backup to a client-certificate capable version"})
			return
		}
		token := apiTokenFromRequest(r)
		var expectedID int64
		if token != "" {
			if err := s.lookupActiveAPITokenForRequest(r, token, &expectedID); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid API token"})
					return
				}
				log.Printf("ERROR: could not validate API token for mTLS request: %v", err)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not validate API token"})
				return
			}
		}
		tokenID, ok := s.certificateTokenID(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "a valid managed client certificate is required"})
			return
		}
		if token != "" && expectedID != tokenID {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "client certificate does not match the API token"})
			return
		}
		next.ServeHTTP(w, r)
	})
}
