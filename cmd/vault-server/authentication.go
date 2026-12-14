package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"golang.org/x/crypto/bcrypt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

type accountRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	TOTPCode string `json:"totp_code"`
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	if s.rejectBlockedLoginIP(w, r, "web") {
		return
	}
	var req accountRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.recordLoginFailure(r, "web")
		s.recordAuditEvent(r, "login", "failure", "unknown", "web", "", "invalid_request")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}

	if !s.allowLoginAttempt(r, req.Username) {
		s.recordAuditEvent(r, "login", "failure", req.Username, "web", "", "rate_limited")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many login attempts"})
		return
	}
	if s.delayLoginAction(w, r) {
		return
	}

	account, _, err := s.loadAccount(req.Username)
	if err != nil {
		s.recordLoginFailure(r, "web")
		s.recordAuditEvent(r, "login", "failure", req.Username, "web", "", "invalid_credentials")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid username or password"})
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(account.passwordHash), []byte(req.Password)); err != nil {
		s.recordLoginFailure(r, "web")
		s.recordAuditEvent(r, "login", "failure", req.Username, "web", "", "invalid_credentials")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid username or password"})
		return
	}
	if account.locked == 1 {
		s.recordAuditEvent(r, "login", "failure", req.Username, "web", "", "account_locked")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "account is locked"})
		return
	}
	enforceMFA, err := s.mfaEnforcementEnabledForRequest(r)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read MFA settings"})
		return
	}
	mfaSetupRequired := enforceMFA && account.totpEnabled != 1
	if account.totpEnabled == 1 {
		if !s.requestIsHTTPS(r) {
			writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "HTTPS is required for two-factor login"})
			return
		}
		if req.TOTPCode == "" {
			s.recordAuditEvent(r, "login", "challenge", req.Username, "web", "", "totp_required")
			writeJSON(w, http.StatusOK, map[string]bool{"requires_totp": true})
			return
		}
		valid, err := s.verifyAccountSecondFactor(req.Username, account.totpSecret.String, req.TOTPCode, account.role)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify authentication code"})
			return
		}
		if !valid {
			s.recordLoginFailure(r, "web")
			s.recordAuditEvent(r, "login", "failure", req.Username, "web", "", "invalid_second_factor")
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid username, password, or authentication code"})
			return
		}
	}

	tokenBytes := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, tokenBytes); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create session"})
		return
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	sessionTTL := defaultSessionTTL
	if account.totpEnabled == 1 {
		sessionTTL = totpSessionTTL
	}
	session := sessionInfo{
		username:           req.Username,
		role:               account.role,
		expiresAt:          time.Now().Add(sessionTTL),
		ttl:                sessionTTL,
		mustChangePassword: account.mustChangePassword == 1,
		timezone:           account.timezone,
	}
	if err := s.storeSessionForRequest(r, token, session); err != nil {
		s.recordAuditEvent(r, "login", "failure", req.Username, "web", "", "session_storage_error")
		log.Printf("ERROR: could not store web session: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create session"})
		return
	}
	if !mfaSetupRequired {
		s.resetLoginFailuresAfterSuccess(r)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "vault_session",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.requestIsHTTPS(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
	if mfaSetupRequired {
		s.recordAuditEvent(r, "login", "challenge", req.Username, "web", "", "mfa_setup_required")
		writeJSON(w, http.StatusOK, map[string]any{
			"token":                token,
			"requires_mfa_setup":   true,
			"must_change_password": account.mustChangePassword == 1,
		})
		return
	}
	if account.mustChangePassword == 1 {
		s.recordAuditEvent(r, "login", "challenge", req.Username, "web", "", "password_change_required")
		writeJSON(w, http.StatusOK, map[string]any{
			"token":                token,
			"must_change_password": true,
		})
		return
	}
	s.recordAuditEvent(r, "login", "success", req.Username, "web", "", "")
	writeJSON(w, http.StatusOK, map[string]string{"token": token})
}

func (s *server) loginLDAP(w http.ResponseWriter, r *http.Request) {
	if s.rejectBlockedLoginIP(w, r, "api") {
		return
	}
	username := r.PathValue("username")
	var req accountRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.recordLoginFailure(r, "api")
		s.recordAuditEvent(r, "login", "failure", username, "api", "", "invalid_request")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	if !s.allowLoginAttempt(r, username) {
		s.recordAuditEvent(r, "login", "failure", username, "api", "", "rate_limited")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many login attempts"})
		return
	}
	if s.delayLoginAction(w, r) {
		return
	}
	account, _, err := s.loadAccountForRequest(r, username)
	if err != nil {
		s.recordLoginFailure(r, "api")
		s.recordAuditEvent(r, "login", "failure", username, "api", "", "invalid_credentials")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid username or password"})
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(account.passwordHash), []byte(req.Password)); err != nil {
		s.recordLoginFailure(r, "api")
		s.recordAuditEvent(r, "login", "failure", username, "api", "", "invalid_credentials")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid username or password"})
		return
	}
	if account.locked == 1 {
		s.recordAuditEvent(r, "login", "failure", username, "api", "", "account_locked")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "account is locked"})
		return
	}
	if account.mustChangePassword == 1 {
		s.recordAuditEvent(r, "login", "challenge", username, "api", "", "password_change_required")
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":                "password change is required through web login",
			"must_change_password": true,
		})
		return
	}
	enforceMFA, err := s.mfaEnforcementEnabledForRequest(r)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read MFA settings"})
		return
	}
	if enforceMFA && account.totpEnabled != 1 {
		s.recordAuditEvent(r, "login", "challenge", username, "api", "", "mfa_setup_required")
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":              "MFA setup is required through web login",
			"requires_mfa_setup": true,
		})
		return
	}
	if account.totpEnabled == 1 {
		if !s.requestIsHTTPS(r) {
			writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "HTTPS is required for two-factor login"})
			return
		}
		if req.TOTPCode == "" {
			s.recordLoginFailure(r, "api")
			s.recordAuditEvent(r, "login", "failure", username, "api", "", "totp_required")
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication code required"})
			return
		}
		valid, err := s.verifyAccountSecondFactorForRequest(r, username, account.totpSecret.String, req.TOTPCode, account.role)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify authentication code"})
			return
		}
		if !valid {
			s.recordLoginFailure(r, "api")
			s.recordAuditEvent(r, "login", "failure", username, "api", "", "invalid_second_factor")
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid username, password, or authentication code"})
			return
		}
	}
	tokenBytes := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, tokenBytes); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create session"})
		return
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	session := sessionInfo{
		username:  username,
		role:      account.role,
		expiresAt: time.Now().Add(defaultSessionTTL),
		ttl:       defaultSessionTTL,
		timezone:  account.timezone,
	}
	if err := s.storeSessionForRequest(r, token, session); err != nil {
		s.recordAuditEvent(r, "login", "failure", username, "api", "", "session_storage_error")
		log.Printf("ERROR: could not store LDAP login session: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create session"})
		return
	}
	s.resetLoginFailuresAfterSuccess(r)
	s.recordAuditEvent(r, "login", "success", username, "api", "", "")
	writeJSON(w, http.StatusOK, map[string]any{"auth": map[string]any{"client_token": token}})
}

func (s *server) allowLoginAttempt(r *http.Request, username string) bool {
	now := time.Now()
	username = strings.ToLower(strings.TrimSpace(username))
	keys := []string{"ip:" + s.clientIP(r)}
	if username != "" {
		keys = append(keys, "account:"+username)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := now.Add(-loginAttemptWindow)
	for key, attempts := range s.attempts {
		recent := attempts[:0]
		for _, attempt := range attempts {
			if attempt.After(cutoff) {
				recent = append(recent, attempt)
			}
		}
		if len(recent) == 0 {
			delete(s.attempts, key)
		} else {
			s.attempts[key] = recent
		}
	}
	for _, key := range keys {
		if len(s.attempts[key]) >= loginAttemptLimit {
			return false
		}
	}
	for _, key := range keys {
		s.attempts[key] = append(s.attempts[key], now)
	}
	return true
}

func (s *server) authorizedWeb(r *http.Request) bool {
	_, ok := s.sessionFromRequest(r)
	return ok
}

func (s *server) sessionFromRequest(r *http.Request) (sessionInfo, bool) {
	cookie, err := r.Cookie("vault_session")
	if err != nil {
		return sessionInfo{}, false
	}
	return s.sessionForTokenForRequest(r, cookie.Value)
}

func (s *server) requireAdmin(w http.ResponseWriter, r *http.Request) bool {
	session, ok := s.sessionFromRequest(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return false
	}
	if session.role != "admin" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "administrator access required"})
		return false
	}
	return true
}

func (s *server) authorizedAPI(r *http.Request) bool {
	token := apiTokenFromRequest(r)
	var tokenID int64
	if err := s.lookupActiveAPITokenForRequest(r, token, &tokenID); err != nil {
		return false
	}
	enforced, err := s.mtlsSettingsForRequest(r)
	if err != nil {
		return false
	}
	if !enforced {
		return true
	}
	certTokenID, ok := s.certificateTokenID(r)
	return ok && certTokenID == tokenID
}

func (s *server) authorizedToken(token string) bool {
	_, ok := s.sessionForToken(token)
	return ok
}

func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	token := ""
	if cookie, err := r.Cookie("vault_session"); err == nil {
		token = cookie.Value
	}
	http.SetCookie(w, &http.Cookie{Name: "vault_session", Value: "", Path: "/", HttpOnly: true, Secure: s.requestIsHTTPS(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
	if err := s.deleteSession(token); err != nil {
		log.Printf("ERROR: could not complete logout: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not complete logout"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged out"})
}

func (s *server) webSession(w http.ResponseWriter, r *http.Request) {
	session, ok := s.sessionFromRequest(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	result := map[string]any{
		"authenticated":        true,
		"role":                 session.role,
		"must_change_password": session.mustChangePassword,
	}
	if session.role == "operator" {
		access, ok := s.webSecretAccessForRequest(w, r)
		if !ok {
			return
		}
		result["secret_mounts"] = access.mounts
	}
	writeJSON(w, http.StatusOK, result)
}
