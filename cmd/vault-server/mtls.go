package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"

	"vault-server/internal/backup"
)

type managedClientCA struct {
	certificate *x509.Certificate
	signer      crypto.Signer
}

type issuedClientCertificate struct {
	Certificate string
	PrivateKey  string
	ExpiresAt   time.Time
	Serial      string
}

const enforceMFASetting = "enforce_mfa"

func (s *server) loadOrCreateManagedClientCA() error {
	const certKey = "managed_client_ca_certificate"
	const signerKey = "managed_client_ca_signer"

	var certPEM, encryptedSigner string
	certErr := s.db.QueryRow("SELECT value FROM server_settings WHERE key = ?", certKey).Scan(&certPEM)
	signerErr := s.db.QueryRow("SELECT value FROM server_settings WHERE key = ?", signerKey).Scan(&encryptedSigner)
	if certErr == nil && signerErr == nil {
		certBlock, _ := pem.Decode([]byte(certPEM))
		if certBlock == nil {
			return fmt.Errorf("stored managed client CA certificate is invalid")
		}
		certificate, err := x509.ParseCertificate(certBlock.Bytes)
		if err != nil {
			return fmt.Errorf("parse stored managed client CA certificate: %w", err)
		}
		signerPEM, err := s.decrypt(encryptedSigner)
		if err != nil {
			return fmt.Errorf("decrypt stored managed client CA key: %w", err)
		}
		signerBlock, _ := pem.Decode(signerPEM)
		if signerBlock == nil {
			return fmt.Errorf("stored managed client CA key is invalid")
		}
		signer, err := x509.ParsePKCS8PrivateKey(signerBlock.Bytes)
		if err != nil {
			return fmt.Errorf("parse stored managed client CA key: %w", err)
		}
		cryptoSigner, ok := signer.(crypto.Signer)
		if !ok {
			return fmt.Errorf("stored managed client CA key cannot sign certificates")
		}
		certPublicKey, err := x509.MarshalPKIXPublicKey(certificate.PublicKey)
		if err != nil {
			return fmt.Errorf("marshal stored managed client CA public key: %w", err)
		}
		signerPublicKey, err := x509.MarshalPKIXPublicKey(cryptoSigner.Public())
		if err != nil {
			return fmt.Errorf("marshal stored managed client CA signer public key: %w", err)
		}
		if !bytes.Equal(certPublicKey, signerPublicKey) || !certificate.IsCA || time.Now().Before(certificate.NotBefore) || !time.Now().Before(certificate.NotAfter) {
			return fmt.Errorf("stored managed client CA certificate and key do not form a valid active signing pair")
		}
		s.clientCA = &managedClientCA{certificate: certificate, signer: cryptoSigner}
		return nil
	}
	if certErr != sql.ErrNoRows || signerErr != sql.ErrNoRows {
		if certErr != nil && certErr != sql.ErrNoRows {
			return certErr
		}
		if signerErr != nil && signerErr != sql.ErrNoRows {
			return signerErr
		}
		return fmt.Errorf("managed client CA certificate and key are inconsistent")
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate managed client CA key: %w", err)
	}
	serial, err := randomCertificateSerial()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Vault Backup Managed Client CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("create managed client CA certificate: %w", err)
	}
	certificate, err := x509.ParseCertificate(certDER)
	if err != nil {
		return fmt.Errorf("parse generated managed client CA certificate: %w", err)
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	signerDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal managed client CA key: %w", err)
	}
	signerPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: signerDER})
	encryptedSigner, err = s.encrypt(signerPEM)
	if err != nil {
		return fmt.Errorf("protect managed client CA key: %w", err)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("INSERT OR IGNORE INTO server_settings(key, value) VALUES (?, ?)", certKey, certPEM); err != nil {
		return err
	}
	if _, err := tx.Exec("INSERT OR IGNORE INTO server_settings(key, value) VALUES (?, ?)", signerKey, encryptedSigner); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.clientCA = &managedClientCA{certificate: certificate, signer: key}
	return nil
}

func randomCertificateSerial() (*big.Int, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generate certificate serial number: %w", err)
	}
	return serial, nil
}

func (s *server) issueClientCertificate(tokenID int64, expiresAt time.Time) (issuedClientCertificate, error) {
	if s.clientCA == nil {
		return issuedClientCertificate{}, fmt.Errorf("managed client CA is not initialized")
	}
	expiresAt = time.Unix(expiresAt.Unix(), 0).UTC()
	now := time.Now().UTC()
	if !expiresAt.After(now) {
		return issuedClientCertificate{}, fmt.Errorf("API token expiry must be in the future")
	}
	if expiresAt.After(now.Add(maxAPITokenLifetime)) {
		return issuedClientCertificate{}, fmt.Errorf("API token expiry cannot exceed one year")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return issuedClientCertificate{}, fmt.Errorf("generate client certificate key: %w", err)
	}
	serial, err := randomCertificateSerial()
	if err != nil {
		return issuedClientCertificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: fmt.Sprintf("vault-backup-token-%d", tokenID)},
		NotBefore:    now.Add(-2 * time.Minute),
		NotAfter:     expiresAt,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, s.clientCA.certificate, &key.PublicKey, s.clientCA.signer)
	if err != nil {
		return issuedClientCertificate{}, fmt.Errorf("issue client certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return issuedClientCertificate{}, fmt.Errorf("marshal client certificate key: %w", err)
	}
	return issuedClientCertificate{
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})),
		PrivateKey:  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
		ExpiresAt:   expiresAt,
		Serial:      serial.Text(16),
	}, nil
}

func (s *server) saveClientCertificate(tx *sql.Tx, tokenID int64, issued issuedClientCertificate) error {
	_, err := tx.Exec(`
		INSERT INTO managed_client_certificates(serial_number, token_id, certificate_pem, created_at, not_after)
		VALUES (?, ?, ?, ?, ?)`,
		issued.Serial,
		tokenID,
		issued.Certificate,
		time.Now().Unix(),
		issued.ExpiresAt.Unix(),
	)
	return err
}

func (s *server) mtlsSettings() (bool, error) {
	return s.mtlsSettingsForRequest(nil)
}

func (s *server) mtlsSettingsForRequest(r *http.Request) (bool, error) {
	var enforced string
	_, err := measureDBQueryNamed(r, "mtls_settings", func() (struct{}, error) {
		return struct{}{}, s.db.QueryRow("SELECT value FROM server_settings WHERE key = 'enforce_mtls'").Scan(&enforced)
	})
	if err != nil && err != sql.ErrNoRows {
		return false, err
	}
	return enforced == "true", nil
}

func (s *server) mfaEnforcementEnabled() (bool, error) {
	return s.mfaEnforcementEnabledForRequest(nil)
}

func (s *server) mfaEnforcementEnabledForRequest(r *http.Request) (bool, error) {
	var value string
	_, err := measureDBQueryNamed(r, "mfa_settings", func() (struct{}, error) {
		return struct{}{}, s.db.QueryRow("SELECT value FROM server_settings WHERE key = ?", enforceMFASetting).Scan(&value)
	})
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	enabled, err := strconv.ParseBool(value)
	if err != nil {
		return false, fmt.Errorf("invalid %s setting: %w", enforceMFASetting, err)
	}
	return enabled, nil
}

func (s *server) certificateTokenID(r *http.Request) (int64, bool) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
		return 0, false
	}
	serial := r.TLS.PeerCertificates[0].SerialNumber.Text(16)
	var tokenID int64
	_, err := measureDBQueryNamed(r, "client_certificate_validation", func() (struct{}, error) {
		return struct{}{}, s.db.QueryRow(`
			SELECT certificates.token_id
			FROM managed_client_certificates AS certificates
			JOIN api_tokens ON api_tokens.id = certificates.token_id
			WHERE certificates.serial_number = ?
			  AND certificates.revoked_at IS NULL
			  AND certificates.not_after > ?
			  AND api_tokens.revoked_at IS NULL
			  AND api_tokens.expires_at >= ?`,
			serial,
			time.Now().Unix(),
			time.Now().Unix(),
		).Scan(&tokenID)
	})
	return tokenID, err == nil
}

func apiTokenFromRequest(r *http.Request) string {
	token := r.Header.Get("X-Vault-Token")
	if token == "" {
		token = r.Header.Get("Authorization")
		if after, ok := strings.CutPrefix(token, "Bearer "); ok {
			token = after
		}
	}
	return token
}

func (s *server) lookupActiveAPITokenForRequest(r *http.Request, token string, tokenID *int64) error {
	if token == "" {
		return sql.ErrNoRows
	}
	hash := sha256.Sum256([]byte(token))
	_, err := measureDBQueryNamed(r, "api_token_validation", func() (struct{}, error) {
		return struct{}{}, s.db.QueryRow(
			"SELECT id FROM api_tokens WHERE token_hash = ? AND revoked_at IS NULL AND expires_at >= ?",
			hex.EncodeToString(hash[:]),
			time.Now().Unix(),
		).Scan(tokenID)
	})
	return err
}

func (s *server) getSettings(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	enforced, err := s.mtlsSettings()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read settings"})
		return
	}
	autoBlock, err := s.autoBlockLoginIPEnabled()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read settings"})
		return
	}
	enforceMFA, err := s.mfaEnforcementEnabled()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read settings"})
		return
	}
	fileLogging, err := s.fileLoggingEnabled()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read settings"})
		return
	}
	accessLogDisabled, err := readAccessLogDisabledSetting(s.db)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read settings"})
		return
	}
	operatorAudit, err := s.operatorAuditEnabled()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read settings"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"app_name":                       s.currentAppName(),
		"enforce_mtls":                   enforced,
		"auto_block_login_bruteforce_ip": autoBlock,
		"enforce_mfa":                    enforceMFA,
		"file_logging":                   fileLogging,
		"disable_access_log":             accessLogDisabled,
		"allow_operator_audit":           operatorAudit,
		"operators_extension_enabled":    s.operatorDB != nil,
		"backup_extension_enabled":       s.backupEnabled,
	})
}

func (s *server) updateSettings(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	if !s.requestIsHTTPS(r) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "HTTPS is required to change security settings"})
		return
	}
	var request struct {
		AppName                    *string `json:"app_name"`
		EnforceMTLS                *bool   `json:"enforce_mtls"`
		AutoBlockLoginBruteforceIP *bool   `json:"auto_block_login_bruteforce_ip"`
		EnforceMFA                 *bool   `json:"enforce_mfa"`
		FileLogging                *bool   `json:"file_logging"`
		DisableAccessLog           *bool   `json:"disable_access_log"`
		AllowOperatorAudit         *bool   `json:"allow_operator_audit"`
		EnableOperators            *bool   `json:"enable_operators_extension"`
		EnableBackup               *bool   `json:"enable_backup_extension"`
	}
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid settings"})
		return
	}
	appName := s.currentAppName()
	if request.AppName != nil {
		var err error
		appName, err = normalizeAppName(*request.AppName)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}
	enableOperators := request.EnableOperators != nil && *request.EnableOperators && s.operatorDB == nil
	enableBackup := request.EnableBackup != nil && *request.EnableBackup && !s.backupEnabled
	if request.AllowOperatorAudit != nil && s.operatorDB == nil && !enableOperators {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "operator extension is not enabled"})
		return
	}
	if request.EnforceMTLS == nil && request.AutoBlockLoginBruteforceIP == nil &&
		request.EnforceMFA == nil && request.FileLogging == nil && request.DisableAccessLog == nil &&
		request.AllowOperatorAudit == nil && request.AppName == nil && !enableOperators && !enableBackup {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no settings provided"})
		return
	}
	operatorsPrepared := false
	if enableOperators {
		if err := s.enableOperatorsExtension(); err != nil {
			log.Printf("ERROR: could not enable operators extension: %v", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not enable operators extension"})
			return
		}
		operatorsPrepared = true
	}
	settingsSaved := false
	defer func() {
		if operatorsPrepared && !settingsSaved {
			if s.operatorDB != nil {
				_ = s.operatorDB.Close()
			}
			s.operatorDB = nil
			s.operatorHandler = nil
			s.operatorMasterKey = nil
			s.backupConfig.operatorDBPath = ""
			s.backupConfig.operatorKey = nil
			s.refreshServerBackupConfig()
		}
	}()
	enforced, err := s.mtlsSettings()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read settings"})
		return
	}
	autoBlock, err := s.autoBlockLoginIPEnabled()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read settings"})
		return
	}
	enforceMFA, err := s.mfaEnforcementEnabled()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read settings"})
		return
	}
	fileLogging, err := s.fileLoggingEnabled()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read settings"})
		return
	}
	accessLogDisabled, err := readAccessLogDisabledSetting(s.db)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read settings"})
		return
	}
	operatorAudit, err := s.operatorAuditEnabled()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read settings"})
		return
	}
	fileLoggingWasEnabled := fileLogging
	if request.EnforceMTLS != nil {
		enforced = *request.EnforceMTLS
	}
	if request.AutoBlockLoginBruteforceIP != nil {
		autoBlock = *request.AutoBlockLoginBruteforceIP
	}
	if request.EnforceMFA != nil {
		enforceMFA = *request.EnforceMFA
	}
	if request.FileLogging != nil {
		fileLogging = *request.FileLogging
	}
	if request.DisableAccessLog != nil {
		accessLogDisabled = *request.DisableAccessLog
	}
	if request.AllowOperatorAudit != nil {
		operatorAudit = *request.AllowOperatorAudit
	}
	enableFileLogging := request.FileLogging != nil && *request.FileLogging && !fileLoggingWasEnabled
	if request.DisableAccessLog != nil && s.logWriter == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "access logging is unavailable"})
		return
	}
	preparedFileLogging := false
	if enableFileLogging && s.logWriter == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "file logging is unavailable"})
		return
	}
	if enableFileLogging {
		if err := s.logWriter.EnableFileLogging(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not enable file logging"})
			return
		}
		preparedFileLogging = true
	}
	fileLoggingSaved := false
	defer func() {
		if preparedFileLogging && !fileLoggingSaved {
			if err := s.logWriter.DisableFileLogging(); err != nil {
				log.Printf("ERROR: could not roll back file logging: %v", err)
			}
		}
	}()
	tx, err := s.db.Begin()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save settings"})
		return
	}
	defer tx.Rollback()
	if request.AppName != nil {
		if _, err := tx.Exec(
			"INSERT INTO server_settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
			appNameSetting,
			appName,
		); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save settings"})
			return
		}
	}
	if request.EnforceMTLS != nil {
		if _, err := tx.Exec(
			"INSERT INTO server_settings(key, value) VALUES ('enforce_mtls', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
			strconv.FormatBool(enforced),
		); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save settings"})
			return
		}
	}
	if request.AutoBlockLoginBruteforceIP != nil {
		if _, err := tx.Exec(
			"INSERT INTO server_settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
			autoBlockLoginIPSetting,
			strconv.FormatBool(autoBlock),
		); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save settings"})
			return
		}
	}
	if request.EnforceMFA != nil {
		if _, err := tx.Exec(
			"INSERT INTO server_settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
			enforceMFASetting,
			strconv.FormatBool(enforceMFA),
		); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save settings"})
			return
		}
	}
	if request.FileLogging != nil {
		if _, err := tx.Exec(
			"INSERT INTO server_settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
			serverFileLoggingSetting,
			strconv.FormatBool(fileLogging),
		); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save settings"})
			return
		}
	}
	if request.DisableAccessLog != nil {
		if _, err := tx.Exec(
			"INSERT INTO server_settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
			serverAccessLogDisabledSetting,
			strconv.FormatBool(accessLogDisabled),
		); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save settings"})
			return
		}
	}
	if request.AllowOperatorAudit != nil {
		if _, err := tx.Exec(
			"INSERT INTO server_settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
			operatorAuditSetting,
			strconv.FormatBool(operatorAudit),
		); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save settings"})
			return
		}
	}
	if enableOperators {
		if _, err := tx.Exec(
			"INSERT INTO server_settings(key, value) VALUES (?, 'true') ON CONFLICT(key) DO UPDATE SET value = excluded.value",
			operatorExtensionEnabledSetting,
		); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save extension settings"})
			return
		}
	}
	if enableBackup {
		if _, err := tx.Exec(
			"INSERT INTO server_settings(key, value) VALUES (?, 'true') ON CONFLICT(key) DO UPDATE SET value = excluded.value",
			backup.EnabledSetting,
		); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save extension settings"})
			return
		}
	}
	if err := tx.Commit(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save settings"})
		return
	}
	settingsSaved = true
	fileLoggingSaved = preparedFileLogging
	if request.AppName != nil {
		s.appNameMu.Lock()
		s.appName = appName
		s.appNameMu.Unlock()
	}
	if enableBackup {
		s.backupEnabled = true
		automatic, cronExpression, _, settingsErr := backup.ReadSettings(s.db)
		if settingsErr != nil {
			log.Printf("ERROR: backup extension was enabled but its settings could not be read: %v", settingsErr)
		} else if automatic {
			if err := s.backupHandlerOrNew().ConfigureSchedule(true, cronExpression); err != nil {
				log.Printf("ERROR: backup extension was enabled but its schedule could not be applied: %v", err)
			}
		}
	}
	if request.DisableAccessLog != nil && s.logWriter != nil {
		s.logWriter.setAccessLoggingEnabled(!accessLogDisabled)
	}
	if request.FileLogging != nil && !*request.FileLogging && s.logWriter != nil {
		if err := s.logWriter.DisableFileLogging(); err != nil {
			log.Printf("ERROR: could not disable file logging cleanly: %v", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "file logging was disabled but the log file could not be closed cleanly"})
			return
		}
	}
	detail := ""
	if request.AppName != nil {
		detail = appNameSetting + "=" + appName
	}
	if request.EnforceMFA != nil {
		if detail != "" {
			detail += ","
		}
		detail += enforceMFASetting + "=" + strconv.FormatBool(enforceMFA)
	}
	if request.FileLogging != nil {
		if detail != "" {
			detail += ","
		}
		detail += serverFileLoggingSetting + "=" + strconv.FormatBool(fileLogging)
	}
	if request.DisableAccessLog != nil {
		if detail != "" {
			detail += ","
		}
		detail += serverAccessLogDisabledSetting + "=" + strconv.FormatBool(accessLogDisabled)
	}
	if request.AllowOperatorAudit != nil {
		if detail != "" {
			detail += ","
		}
		detail += operatorAuditSetting + "=" + strconv.FormatBool(operatorAudit)
	}
	if enableOperators {
		if detail != "" {
			detail += ","
		}
		detail += operatorExtensionEnabledSetting + "=true"
	}
	if enableBackup {
		if detail != "" {
			detail += ","
		}
		detail += backup.EnabledSetting + "=true"
	}
	s.recordAuditEvent(r, "update_settings", "success", s.auditRequestActor(r, "web"), "web", "server-settings", detail)
	writeJSON(w, http.StatusOK, map[string]any{
		"app_name":                       s.currentAppName(),
		"enforce_mtls":                   enforced,
		"auto_block_login_bruteforce_ip": autoBlock,
		"enforce_mfa":                    enforceMFA,
		"file_logging":                   fileLogging,
		"disable_access_log":             accessLogDisabled,
		"allow_operator_audit":           operatorAudit,
		"operators_extension_enabled":    s.operatorDB != nil,
		"backup_extension_enabled":       s.backupEnabled,
	})
}

func (s *server) issueAPITokenCertificate(w http.ResponseWriter, r *http.Request) {
	session, ok := s.sessionFromRequest(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if !s.requestIsHTTPS(r) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "HTTPS is required to issue client credentials"})
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid token id"})
		return
	}
	if session.role != "admin" {
		owned, err := s.operatorOwnsAPIToken(id, session.username)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify API token ownership"})
			return
		}
		if !owned {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "active API token not found"})
			return
		}
	}
	tx, err := s.db.Begin()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not issue client certificate"})
		return
	}
	defer tx.Rollback()
	var mtlsSetting string
	if err := tx.QueryRow("SELECT value FROM server_settings WHERE key = 'enforce_mtls'").Scan(&mtlsSetting); err != nil && err != sql.ErrNoRows {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read mTLS settings"})
		return
	}
	if mtlsSetting != "true" {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "client certificates are only available when mutual TLS enforcement is enabled"})
		return
	}
	var tokenExpiresAt int64
	if err := tx.QueryRow(
		"SELECT expires_at FROM api_tokens WHERE id = ? AND revoked_at IS NULL AND expires_at > ?",
		id, time.Now().Unix(),
	).Scan(&tokenExpiresAt); err != nil {
		if err == sql.ErrNoRows {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "active API token not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read API token"})
		return
	}
	tokenExpiry := time.Unix(tokenExpiresAt, 0).UTC()
	issued, err := s.issueClientCertificate(id, tokenExpiry)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not issue client certificate"})
		return
	}
	now := time.Now().Unix()
	if _, err := tx.Exec(
		"UPDATE managed_client_certificates SET revoked_at = ? WHERE token_id = ? AND revoked_at IS NULL",
		now, id,
	); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not issue client certificate"})
		return
	}
	if err := s.saveClientCertificate(tx, id, issued); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not issue client certificate"})
		return
	}
	if err := tx.Commit(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not issue client certificate"})
		return
	}
	s.recordAuditEvent(r, "issue_certificate", "success", s.auditRequestActor(r, "web"), "web", "api-token:"+strconv.FormatInt(id, 10), "")
	writeJSON(w, http.StatusCreated, map[string]any{
		"client_certificate":            issued.Certificate,
		"client_private_key":            issued.PrivateKey,
		"client_certificate_expires_at": issued.ExpiresAt.UTC().Format(time.RFC3339),
	})
}
