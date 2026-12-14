package main

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
	"vault-server/internal/backup"
	"vault-server/internal/operator"
	timezonecatalog "vault-server/internal/timezone"
)

//go:embed *.gohtml public
var embeddedFiles embed.FS

var pageTemplate = template.Must(template.New("").Funcs(template.FuncMap{
	"appName": displayAppName,
}).ParseFS(embeddedFiles, "*.gohtml"))

func displayAppName(value any) string {
	name, ok := value.(string)
	if !ok || strings.TrimSpace(name) == "" {
		return defaultAppName
	}
	return name
}

func normalizeAppName(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("app name is required")
	}
	if utf8.RuneCountInString(value) > maxAppNameLength {
		return "", fmt.Errorf("app name must be at most %d characters", maxAppNameLength)
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return "", errors.New("app name cannot contain control characters")
		}
	}
	return value, nil
}

func (s *server) currentAppName() string {
	s.appNameMu.RLock()
	name := s.appName
	s.appNameMu.RUnlock()
	return displayAppName(name)
}

func (s *server) loadAppName() error {
	value, err := readServerSetting(s.db, appNameSetting)
	if err != nil {
		return err
	}
	if value == "" {
		s.appNameMu.Lock()
		s.appName = defaultAppName
		s.appNameMu.Unlock()
		return nil
	}
	value, err = normalizeAppName(value)
	if err != nil {
		return fmt.Errorf("invalid stored app name: %w", err)
	}
	s.appNameMu.Lock()
	s.appName = value
	s.appNameMu.Unlock()
	return nil
}

func serveEmbeddedAsset(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, err := embeddedFiles.ReadFile("public/" + name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(data)
	}
}

func (s *server) serveHome(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		s.serveNotFound(w, r)
		return
	}
	destination := "/secrets.html"
	if s.adminName == "" {
		destination = "/setup.html"
		if s.setupLocked() {
			destination = "/lock.html"
		}
	} else if !s.authorizedWeb(r) {
		destination = "/login.html"
	}
	s.renderPage(w, "index.gohtml", http.StatusOK, map[string]string{"Destination": destination})
}

func (s *server) serveSetup(w http.ResponseWriter, r *http.Request) {
	if s.adminName != "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if s.setupLocked() {
		s.serveLocked(w, r)
		return
	}
	s.renderPage(w, "setup.gohtml", http.StatusOK, map[string]bool{"ACMEAvailable": s.acmeAvailable})
}

func (s *server) serveLogin(w http.ResponseWriter, r *http.Request) {
	if s.adminName == "" {
		destination := "/setup.html"
		if s.setupLocked() {
			destination = "/lock.html"
		}
		http.Redirect(w, r, destination, http.StatusSeeOther)
		return
	}
	if s.authorizedWeb(r) {
		http.Redirect(w, r, "/secrets.html", http.StatusSeeOther)
		return
	}
	autoBlockLoginIPEnabled, err := s.autoBlockLoginIPEnabled()
	if err != nil {
		log.Printf("ERROR: could not read automatic login IP blocking setting: %v", err)
		http.Error(w, "could not load login page", http.StatusInternalServerError)
		return
	}
	s.renderPage(w, "login.gohtml", http.StatusOK, map[string]bool{
		"AutoBlockLoginIPEnabled": autoBlockLoginIPEnabled,
	})
}

func (s *server) serveSecrets(w http.ResponseWriter, r *http.Request) {
	s.serveProtectedPage(w, r, "secret.gohtml")
}

func (s *server) serveSecretBrowser(w http.ResponseWriter, r *http.Request) {
	s.serveProtectedPage(w, r, "secrets.gohtml")
}

func (s *server) serveTokens(w http.ResponseWriter, r *http.Request) {
	s.serveProtectedPage(w, r, "token.gohtml")
}

func (s *server) serveAudit(w http.ResponseWriter, r *http.Request) {
	s.serveProtectedPage(w, r, "audit.gohtml")
}

func (s *server) serveAccount(w http.ResponseWriter, r *http.Request) {
	s.serveProtectedPage(w, r, "account.gohtml")
}

func redirectSettingsPage(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/settings.html", http.StatusMovedPermanently)
}

func (s *server) serveSettings(w http.ResponseWriter, r *http.Request) {
	s.serveAdminProtectedPage(w, r, "settings.gohtml")
}

func (s *server) serveBackup(w http.ResponseWriter, r *http.Request) {
	if !s.backupEnabled {
		s.serveNotFound(w, r)
		return
	}
	if s.adminName == "" {
		destination := "/setup.html"
		if s.setupLocked() {
			destination = "/lock.html"
		}
		http.Redirect(w, r, destination, http.StatusSeeOther)
		return
	}
	session, ok := s.sessionFromRequest(r)
	if !ok {
		s.renderPage(w, "401.gohtml", http.StatusUnauthorized, nil)
		return
	}
	if session.role != "admin" {
		http.Error(w, "administrator access required", http.StatusForbidden)
		return
	}
	var output bytes.Buffer
	if err := backup.RenderPageWithBranding(&output, s.operatorDB != nil, s.currentAppName()); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = output.WriteTo(w)
}

func (s *server) serveOperators(w http.ResponseWriter, r *http.Request) {
	if s.operatorDB == nil {
		s.serveNotFound(w, r)
		return
	}
	if s.adminName == "" {
		destination := "/setup.html"
		if s.setupLocked() {
			destination = "/lock.html"
		}
		http.Redirect(w, r, destination, http.StatusSeeOther)
		return
	}
	session, ok := s.sessionFromRequest(r)
	if !ok {
		s.renderPage(w, "401.gohtml", http.StatusUnauthorized, nil)
		return
	}
	if session.role != "admin" {
		http.Error(w, "administrator access required", http.StatusForbidden)
		return
	}
	var output bytes.Buffer
	if err := operator.RenderPageWithBranding(&output, s.backupEnabled, s.currentAppName()); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = output.WriteTo(w)
}

func (s *server) serveMounts(w http.ResponseWriter, r *http.Request) {
	s.serveAdminProtectedPage(w, r, "mounts.gohtml")
}

func (s *server) serveAdminProtectedPage(w http.ResponseWriter, r *http.Request, name string) {
	if s.adminName == "" {
		destination := "/setup.html"
		if s.setupLocked() {
			destination = "/lock.html"
		}
		http.Redirect(w, r, destination, http.StatusSeeOther)
		return
	}
	session, ok := s.sessionFromRequest(r)
	if !ok {
		s.renderPage(w, "401.gohtml", http.StatusUnauthorized, nil)
		return
	}
	if session.role != "admin" {
		http.Error(w, "administrator access required", http.StatusForbidden)
		return
	}
	s.renderPage(w, name, http.StatusOK, map[string]any{
		"IsAdmin":      true,
		"HasOperators": s.operatorDB != nil,
		"HasBackup":    s.backupEnabled,
		"Timezone":     sessionTimezone(session),
	})
}

func (s *server) serveProtectedPage(w http.ResponseWriter, r *http.Request, name string) {
	if s.adminName == "" {
		destination := "/setup.html"
		if s.setupLocked() {
			destination = "/lock.html"
		}
		http.Redirect(w, r, destination, http.StatusSeeOther)
		return
	}
	session, ok := s.sessionFromRequest(r)
	if !ok {
		s.renderPage(w, "401.gohtml", http.StatusUnauthorized, nil)
		return
	}
	allowOperatorAudit := false
	if session.role == "operator" {
		var err error
		allowOperatorAudit, err = s.operatorAuditEnabled()
		if err != nil {
			log.Printf("ERROR: could not read operator audit setting: %v", err)
			http.Error(w, "could not verify audit access", http.StatusInternalServerError)
			return
		}
	}
	data := map[string]any{
		"IsAdmin":            session.role == "admin",
		"HasOperators":       s.operatorDB != nil,
		"HasBackup":          s.backupEnabled,
		"AllowOperatorAudit": allowOperatorAudit,
		"Timezone":           sessionTimezone(session),
	}
	if name == "token.gohtml" {
		enforced, err := s.mtlsSettings()
		if err != nil {
			log.Printf("ERROR: could not read mTLS settings for token page: %v", err)
			http.Error(w, "could not read mTLS settings", http.StatusInternalServerError)
			return
		}
		data["EnforceMTLS"] = enforced
	}
	s.renderPage(w, name, http.StatusOK, data)
}

func sessionTimezone(session sessionInfo) string {
	timezone := strings.TrimSpace(session.timezone)
	timezone = canonicalTimezone(timezone)
	if _, err := time.LoadLocation(timezone); err == nil {
		return timezone
	}
	return timezonecatalog.UTC
}

func (s *server) serveLocked(w http.ResponseWriter, r *http.Request) {
	if s.adminName != "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.renderPage(w, "lock.gohtml", http.StatusLocked, nil)
}

func (s *server) serveUnauthorized(w http.ResponseWriter, r *http.Request) {
	s.renderPage(w, "401.gohtml", http.StatusUnauthorized, nil)
}

func (s *server) serveNotFound(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	s.renderPage(w, "404.gohtml", http.StatusNotFound, nil)
}

func (s *server) renderPage(w http.ResponseWriter, name string, status int, data any) {
	templateData := map[string]any{"AppName": s.currentAppName()}
	switch values := data.(type) {
	case map[string]any:
		for key, value := range values {
			templateData[key] = value
		}
	case map[string]string:
		for key, value := range values {
			templateData[key] = value
		}
	case map[string]bool:
		for key, value := range values {
			templateData[key] = value
		}
	}
	var output bytes.Buffer
	if err := pageTemplate.ExecuteTemplate(&output, name, templateData); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = output.WriteTo(w)
}
