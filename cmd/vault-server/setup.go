package main

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"golang.org/x/crypto/bcrypt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"vault-server/internal/backup"
)

type setupKeyRequest struct {
	SetupKey string `json:"setup_key"`
}

type setupDomainsRequest struct {
	SetupKey        string   `json:"setup_key"`
	MainDomain      string   `json:"main_domain"`
	AliasDomains    []string `json:"alias_domains"`
	CertificateMode string   `json:"certificate_mode"`
}

type setupAdminRequest struct {
	SetupKey             string `json:"setup_key"`
	AppName              string `json:"app_name"`
	Username             string `json:"username"`
	Password             string `json:"password"`
	PasswordConfirmation string `json:"password_confirmation"`
	EnableOperators      bool   `json:"enable_operators"`
	EnableBackup         bool   `json:"enable_backup"`
	AuditPeriod          string `json:"audit_period"`
}

func (s *server) setupAvailable(w http.ResponseWriter) bool {
	if s.adminName != "" {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "account already configured"})
		return false
	}
	if s.setupLocked() {
		writeJSON(w, http.StatusLocked, map[string]string{"error": "setup window expired"})
		return false
	}
	return true
}

func (s *server) setupKeyValid(w http.ResponseWriter, key string) bool {
	if subtle.ConstantTimeCompare([]byte(key), []byte(s.setupKey)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid setup key"})
		return false
	}
	return true
}

func (s *server) validateSetupKey(w http.ResponseWriter, r *http.Request) {
	if !s.setupAvailable(w) {
		return
	}
	var req setupKeyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	if !s.setupKeyValid(w, req.SetupKey) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"valid": true})
}

func (s *server) saveSetupDomains(w http.ResponseWriter, r *http.Request) {
	if !s.setupAvailable(w) {
		return
	}
	var req setupDomainsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	if !s.setupKeyValid(w, req.SetupKey) {
		return
	}
	mainDomain, aliasDomains, domains, err := normalizeServerDomains(req.MainDomain, req.AliasDomains)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	certificateMode := strings.TrimSpace(req.CertificateMode)
	if certificateMode == "" {
		certificateMode = serverCertificateModeSelfSigned
	}
	if certificateMode != serverCertificateModeSelfSigned && certificateMode != serverCertificateModeACME {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported server certificate mode"})
		return
	}
	if certificateMode == serverCertificateModeACME {
		if !s.acmeAvailable || s.serverCerts == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ACME certificates require the HTTP listener"})
			return
		}
		if err := s.serverCerts.prepareACME(domains); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
	} else if s.serverCerts != nil {
		if err := s.serverCerts.prepareSelfSigned(domains); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not generate server certificate"})
			return
		}
	}
	aliasesJSON, err := json.Marshal(aliasDomains)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save server domains"})
		return
	}
	tx, err := s.db.Begin()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save server domains"})
		return
	}
	defer tx.Rollback()
	settings := map[string]string{
		serverSettingMainDomain:      mainDomain,
		serverSettingAliasDomains:    string(aliasesJSON),
		serverSettingCertificateMode: certificateMode,
	}
	for key, value := range settings {
		if _, err := tx.Exec(
			"INSERT INTO server_settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
			key, value,
		); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save server domains"})
			return
		}
	}
	if err := tx.Commit(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save server domains"})
		return
	}
	if s.serverCerts != nil {
		s.serverCerts.configure(certificateMode, domains)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"saved": true})
}

func (s *server) setup(w http.ResponseWriter, r *http.Request) {
	if !s.setupAvailable(w) {
		return
	}
	var req setupAdminRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	if !s.setupKeyValid(w, req.SetupKey) {
		return
	}
	if subtle.ConstantTimeCompare([]byte(req.Password), []byte(req.PasswordConfirmation)) != 1 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "passwords do not match"})
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || len(req.Username) > 128 || len(req.Password) < 12 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username required and password must be at least 12 characters"})
		return
	}
	if strings.TrimSpace(req.AppName) == "" {
		req.AppName = defaultAppName
	}
	appName, err := normalizeAppName(req.AppName)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	req.AppName = appName
	auditPeriod, err := normalizeAuditPeriod(req.AuditPeriod)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	configuredAuditStore := s.auditStore
	replaceAuditStore := strings.TrimSpace(s.backupConfig.auditDBPath) != "" &&
		(configuredAuditStore == nil || configuredAuditStore.period != auditPeriod)
	if replaceAuditStore {
		configuredAuditStore, err = openAuditStore(s.backupConfig.auditDBPath, s.dbPassword, auditPeriod)
		if err != nil {
			log.Printf("ERROR: could not configure audit period: %v", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not configure audit storage"})
			return
		}
	}
	rollbackAuditStore := true
	defer func() {
		if rollbackAuditStore && replaceAuditStore && configuredAuditStore != nil {
			_ = configuredAuditStore.Close()
		}
	}()
	if s.operatorDB != nil {
		exists, err := s.accountExists(req.Username)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not check account name"})
			return
		}
		if exists {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "an account with that username already exists"})
			return
		}
	}
	if req.EnableOperators {
		if err := s.enableOperatorsExtension(); err != nil {
			log.Printf("ERROR: could not enable operators extension: %v", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not enable operators extension"})
			return
		}
	}
	loginURL, err := s.setupLoginURL(r)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not prepare login redirect"})
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create account"})
		return
	}
	tx, err := s.db.Begin()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create account"})
		return
	}
	defer tx.Rollback()
	if _, err := tx.Exec("INSERT INTO accounts(username, password_hash, role) VALUES (?, ?, 'admin')", req.Username, string(hash)); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create account"})
		return
	}
	if _, err := tx.Exec(
		"INSERT INTO server_settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
		appNameSetting,
		req.AppName,
	); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save app settings"})
		return
	}
	if _, err := tx.Exec(
		"INSERT INTO server_settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
		auditPeriodSetting,
		auditPeriod,
	); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save audit settings"})
		return
	}
	if req.EnableBackup {
		if _, err := tx.Exec(
			"INSERT INTO server_settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
			backup.EnabledSetting,
			"true",
		); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save extension settings"})
			return
		}
	}
	if _, err := tx.Exec(
		"INSERT INTO server_settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
		operatorExtensionEnabledSetting,
		strconv.FormatBool(req.EnableOperators),
	); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save extension settings"})
		return
	}
	if err := tx.Commit(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create account"})
		return
	}
	s.adminName = req.Username
	s.appNameMu.Lock()
	s.appName = req.AppName
	s.appNameMu.Unlock()
	s.backupEnabled = req.EnableBackup
	oldAuditStore := s.auditStore
	s.auditStore = configuredAuditStore
	rollbackAuditStore = false
	if oldAuditStore != nil && oldAuditStore != configuredAuditStore {
		if err := oldAuditStore.Close(); err != nil {
			log.Printf("WARNING: could not close previous audit store cleanly: %v", err)
		}
	}
	s.setupKey = ""
	if err := os.Remove(s.setupKeyPath); err != nil && !os.IsNotExist(err) {
		log.Printf("WARNING: could not remove setup key file %s: %v", s.setupKeyPath, err)
	}
	writeJSON(w, http.StatusCreated, map[string]string{
		"username":     req.Username,
		"redirect_url": loginURL,
	})
}

func (s *server) setupLoginURL(r *http.Request) (string, error) {
	mainDomain, err := readServerSetting(s.db, serverSettingMainDomain)
	if err != nil {
		return "", err
	}
	if mainDomain == "" {
		return "/login.html", nil
	}

	mode, err := readServerSetting(s.db, serverSettingCertificateMode)
	if err != nil {
		return "", err
	}
	scheme := "http"
	switch mode {
	case serverCertificateModeSelfSigned, serverCertificateModeACME:
		scheme = "https"
	case "":
		if s.requestIsHTTPS(r) {
			scheme = "https"
		}
	default:
		return "", fmt.Errorf("unsupported server certificate mode %q", mode)
	}

	mainDomain, _, _, err = normalizeServerDomains(mainDomain, nil)
	if err != nil {
		return "", fmt.Errorf("invalid configured main domain: %w", err)
	}

	host := mainDomain
	if ip := net.ParseIP(mainDomain); ip != nil && strings.Contains(mainDomain, ":") {
		host = "[" + mainDomain + "]"
	}
	return (&url.URL{Scheme: scheme, Host: host, Path: "/login.html"}).String(), nil
}

func (s *server) setupLocked() bool {
	return !s.setupDeadline.IsZero() && !time.Now().Before(s.setupDeadline)
}
