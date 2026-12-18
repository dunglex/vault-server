package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"vault-server/internal/acme"
	"vault-server/internal/backup"
	"vault-server/internal/operator"
)

type httpErrorLogWriter struct {
	output io.Writer
}

func (w httpErrorLogWriter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("http: TLS handshake error")) &&
		bytes.Contains(p, []byte("tls: unknown certificate")) {
		return len(p), nil
	}
	return w.output.Write(p)
}

func main() {
	if err := runServer(); err != nil {
		log.Fatal(err)
	}
}

func runServer() error {
	log.SetOutput(os.Stdout)
	config, err := loadServerConfigFromProcess()
	if errors.Is(err, errHelpRequested) {
		return nil
	}
	if err != nil {
		return err
	}
	logWriter := newServerLogWriter(os.Stdout, filepath.Join("logs", "vault-server"))
	log.SetOutput(logWriter)
	defer func() {
		if err := logWriter.Close(); err != nil {
			log.Printf("ERROR: could not close file logging cleanly: %v", err)
		}
	}()
	s, err := prepareServer(config, logWriter)
	if err != nil {
		return err
	}
	defer func() {
		if err := s.closeDatabases(); err != nil {
			log.Printf("ERROR: could not close server databases cleanly: %v", err)
		}
	}()
	httpsServer, httpServer := createHTTPServers(config, s)
	return startServer(config, s, httpsServer, httpServer)
}

func prepareServer(config serverConfig, logWriter *serverLogWriter) (_ *server, err error) {
	s := &server{}
	defer func() {
		if err != nil {
			err = errors.Join(err, s.closeDatabases())
		}
	}()
	if config.HTTPAddr != "" {
		log.Printf("WARNING: insecure HTTP listener enabled on %s; traffic is not encrypted", config.HTTPAddr)
	}

	databaseDirs := []string{
		config.DataDir,
		filepath.Dir(config.DBPath),
		filepath.Dir(config.SecretsDBPath),
		filepath.Dir(config.AuditDBPath),
		filepath.Join(config.DataDir, "cert"),
	}
	if config.OperatorDBPath != "" {
		databaseDirs = append(databaseDirs, filepath.Dir(config.OperatorDBPath))
	}
	for _, dir := range databaseDirs {
		if err := os.MkdirAll(dir, 0700); err != nil {
			log.Printf("Could not create directory cleanly: %v", err)
		}
		if err := os.Chmod(dir, 0700); err != nil {
			log.Printf("Could not set directory permissions cleanly: %v", err)
		}
	}

	if err := prepareUncleanDatabaseData(config); err != nil {
		return nil, err
	}

	masterKey, err := loadOrCreateKey(config.DBPath+".key", config.DBPassword)
	if err != nil {
		return nil, err
	}
	secretsMasterKey, err := loadOrCreateKey(config.SecretsDBPath+".key", config.DBPassword)
	if err != nil {
		return nil, err
	}
	db, _, err := openDatabaseWithOptions(config.DBPath, masterKey, config.AllowPlaintextDB)
	if err != nil {
		return nil, err
	}
	s.db = db
	if err := verifyDatabaseIntegrity(db, "application"); err != nil {
		return nil, err
	}
	secretsDB, _, err := openDatabaseWithOptions(config.SecretsDBPath, secretsMasterKey, false)
	if err != nil {
		return nil, err
	}
	s.secretsDB = secretsDB
	if err := verifyDatabaseIntegrity(secretsDB, "secrets"); err != nil {
		return nil, err
	}
	var operatorDB *sql.DB
	var operatorMasterKey []byte
	if config.LegacyAuditDBPath != "" {
		if err := migrateLegacyAuditDirectory(config.LegacyAuditDBPath, config.AuditDBPath); err != nil {
			return nil, err
		}
	}
	auditPeriod, err := readAuditPeriod(db)
	if err != nil {
		return nil, err
	}
	auditStore, err := openAuditStore(config.AuditDBPath, config.DBPassword, auditPeriod)
	if err != nil {
		return nil, err
	}
	s.auditStore = auditStore

	if err := os.Chmod(config.DBPath, 0600); err != nil && !os.IsNotExist(err) {
		log.Printf("Could not set database file permissions cleanly: %v", err)
	}

	if err := initializeDatabase(db); err != nil {
		return nil, err
	}
	var migrateOperatorSetting bool
	config.OperatorDBPath, migrateOperatorSetting, err = resolveOperatorDatabasePath(db, config)
	if err != nil {
		return nil, err
	}
	if config.OperatorDBPath != "" {
		operatorMasterKey, err = loadOrCreateKey(config.OperatorDBPath+".key", config.DBPassword)
		if err != nil {
			return nil, err
		}
		operatorDB, _, err = openDatabaseWithOptions(config.OperatorDBPath, operatorMasterKey, false)
		if err != nil {
			return nil, err
		}
		s.operatorDB = operatorDB
	}
	if operatorDB != nil {
		if err := operator.Initialize(operatorDB); err != nil {
			return nil, err
		}
		if err := operator.MigrateLegacyAccounts(db, operatorDB); err != nil {
			return nil, err
		}
		if migrateOperatorSetting {
			if _, err := db.Exec("INSERT INTO server_settings(key, value) VALUES (?, ?)", operatorExtensionEnabledSetting, "true"); err != nil {
				return nil, fmt.Errorf("save operator extension setting: %w", err)
			}
		}
	}
	fileLogging, err := readFileLoggingSetting(db)
	if err != nil {
		return nil, err
	}
	accessLogDisabled, err := readAccessLogDisabledSetting(db)
	if err != nil {
		return nil, err
	}
	logWriter.setAccessLoggingEnabled(!accessLogDisabled)
	if fileLogging {
		if err := logWriter.EnableFileLogging(); err != nil {
			return nil, err
		}
	}
	if err := initializeSecretsDatabase(secretsDB); err != nil {
		return nil, err
	}
	if err := os.Chmod(config.DBPath, 0600); err != nil {
		log.Printf("Could not set database file permissions cleanly: %v", err)
	}
	if err := os.Chmod(config.SecretsDBPath, 0600); err != nil {
		log.Printf("Could not set secrets database file permissions cleanly: %v", err)
	}
	if config.OperatorDBPath != "" {
		if err := os.Chmod(config.OperatorDBPath, 0600); err != nil {
			log.Printf("Could not set operator database file permissions cleanly: %v", err)
		}
	}
	if config.LegacyTLSCertPath != "" {
		if err := migrateLegacyServerCertificatePair(
			db,
			config.LegacyTLSCertPath,
			config.LegacyTLSKeyPath,
			config.TLSCertPath,
			config.TLSKeyPath,
		); err != nil {
			return nil, err
		}
	}
	certCachePath := filepath.Join(config.DataDir, "cert", "acme-cache")
	legacyCertCachePath := filepath.Join(filepath.Dir(config.DBPath), "acme-cache")
	if err := acme.MigrateCache(legacyCertCachePath, certCachePath); err != nil {
		return nil, err
	}
	serverCerts, err := newServerCertificateManager(
		db,
		config.TLSCertPath,
		config.TLSKeyPath,
		certCachePath,
		config.Addr,
		config.HTTPAddr != "",
	)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(config.DBPath, 0600); err != nil {
		log.Printf("Could not set database file permissions cleanly: %v", err)
	}

	var adminName string
	if err := db.QueryRow("SELECT username FROM accounts WHERE role = 'admin' ORDER BY rowid LIMIT 1").Scan(&adminName); err != nil && err != sql.ErrNoRows {
		return nil, err
	}

	setupKeyPath := config.DBPath + ".setup-key"
	setupKey := ""
	if adminName == "" {
		setupKey = config.SetupKey
		if setupKey == "" {
			var err error
			setupKey, err = loadOrCreateSetupKey(setupKeyPath)
			if err != nil {
				return nil, err
			}
		}
	} else if err := os.Remove(setupKeyPath); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	var setupDeadline time.Time
	if adminName == "" {
		setupDeadline, err = loadOrCreateSetupDeadline(db)
		if err != nil {
			return nil, err
		}
	}
	backupEnabled, err := backup.ReadExtensionEnabled(db)
	if err != nil {
		return nil, err
	}
	operatorDBPath := config.OperatorDBPath
	if operatorDBPath == "" {
		operatorDBPath = defaultOperatorDatabasePath(config.DBPath)
	}

	aead, err := newDatabaseAEAD(masterKey)
	if err != nil {
		return nil, err
	}
	secretsAEAD, err := newDatabaseAEAD(secretsMasterKey)
	if err != nil {
		return nil, err
	}

	// Web server initialization.
	s = &server{
		db:             db,
		secretsDB:      secretsDB,
		operatorDB:     operatorDB,
		auditStore:     auditStore,
		dbPassword:     config.DBPassword,
		operatorDBPath: operatorDBPath,
		setupKey:       setupKey,
		setupKeyPath:   setupKeyPath,
		setupDeadline:  setupDeadline,
		adminName:      adminName,
		aead:           aead,
		secretsAEAD:    secretsAEAD,
		serverCerts:    serverCerts,
		acmeAvailable:  config.HTTPAddr != "",
		logWriter:      logWriter,
		backupEnabled:  backupEnabled,
		backupConfig: serverBackupConfig{
			dataDir:        config.DataDir,
			backupDir:      config.BackupDir,
			dbPath:         config.DBPath,
			secretsDBPath:  config.SecretsDBPath,
			operatorDBPath: config.OperatorDBPath,
			auditDBPath:    config.AuditDBPath,
			dbPassword:     config.DBPassword,
			masterKey:      masterKey,
			secretsKey:     secretsMasterKey,
			operatorKey:    operatorMasterKey,
			allowPlaintext: config.AllowPlaintextDB,
		},
		requestsIdle:   closedSignal(),
		sessions:       map[string]sessionInfo{},
		attempts:       map[string][]time.Time{},
		trustedProxies: config.TrustedProxyRanges,
	}
	if s.operatorDB != nil {
		s.operatorHandler = s.newOperatorHandler()
		s.operatorMasterKey = operatorMasterKey
	}
	if err := s.loadAppName(); err != nil {
		return nil, err
	}
	s.backupHandler = s.newServerBackupHandler()
	// Load or create the managed client CA for mTLS.
	if err := s.loadOrCreateManagedClientCA(); err != nil {
		return nil, err
	}
	return s, nil
}

func createHTTPServers(config serverConfig, s *server) (*http.Server, *http.Server) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.health)
	mux.HandleFunc("GET /live", s.liveness)

	// Serve static assets from embedded files.
	mux.HandleFunc("GET /normalize.css", serveEmbeddedAsset("normalize.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /miligram.css", serveEmbeddedAsset("miligram.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /admin.css", serveEmbeddedAsset("admin.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /notyf.css", serveEmbeddedAsset("notyf.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /notyf.js", serveEmbeddedAsset("notyf.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /sweetalert2.js", serveEmbeddedAsset("sweetalert2.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /confirmations.js", serveEmbeddedAsset("confirmations.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /notifications.js", serveEmbeddedAsset("notifications.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /api-loading.js", serveEmbeddedAsset("api-loading.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /date-time.js", serveEmbeddedAsset("date-time.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /qrcode.js", serveEmbeddedAsset("qrcode.js", "text/javascript; charset=utf-8"))

	// Serve HTML pages.
	for _, path := range []string{"/setup", "/setup.html"} {
		mux.HandleFunc("GET "+path, s.serveSetup)
	}
	for _, path := range []string{"/lock", "/lock.html"} {
		mux.HandleFunc("GET "+path, s.serveLocked)
	}
	for _, path := range []string{"/login", "/login.html"} {
		mux.HandleFunc("GET "+path, s.serveLogin)
	}
	for _, path := range []string{"/secret", "/secret.html"} {
		mux.HandleFunc("GET "+path, s.serveSecrets)
	}
	for _, path := range []string{"/secrets", "/secrets.html"} {
		mux.HandleFunc("GET "+path, s.serveSecretBrowser)
	}
	for _, path := range []string{"/tokens", "/tokens.html"} {
		mux.HandleFunc("GET "+path, s.serveTokens)
	}
	for _, path := range []string{"/settings", "/settings.html"} {
		mux.HandleFunc("GET "+path, s.serveSettings)
	}
	for _, path := range []string{"/security", "/security.html"} {
		mux.HandleFunc("GET "+path, redirectSettingsPage)
	}
	for _, path := range []string{"/operators", "/operators.html"} {
		mux.HandleFunc("GET "+path, s.serveOperators)
	}
	for _, path := range []string{"/mounts", "/mounts.html"} {
		mux.HandleFunc("GET "+path, s.serveMounts)
	}
	for _, path := range []string{"/backup", "/backup.html"} {
		mux.HandleFunc("GET "+path, s.serveBackup)
	}
	for _, path := range []string{"/token", "/token.html"} {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/tokens.html", http.StatusMovedPermanently)
		})
	}
	for _, path := range []string{"/audits", "/audits.html"} {
		mux.HandleFunc("GET "+path, s.serveAudit)
	}
	for _, path := range []string{"/account", "/account.html"} {
		mux.HandleFunc("GET "+path, s.serveAccount)
	}
	for _, path := range []string{"/audit", "/audit.html"} {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/audits.html", http.StatusMovedPermanently)
		})
	}
	for _, path := range []string{"/401", "/401.html"} {
		mux.HandleFunc("GET "+path, s.serveUnauthorized)
	}
	for _, path := range []string{"/404", "/404.html"} {
		mux.HandleFunc("GET "+path, s.serveNotFound)
	}

	// Web endpoints: use same-origin cookie sessions.
	mux.HandleFunc("POST /v1/setup/validate-key", s.validateSetupKey)
	mux.HandleFunc("POST /v1/setup/domains", s.saveSetupDomains)
	mux.HandleFunc("POST /v1/setup", s.setup)
	mux.HandleFunc("POST /v1/auth/login", s.login)
	mux.HandleFunc("POST /v1/auth/logout", s.logout)
	mux.HandleFunc("GET /v1/secrets/{path...}", s.getSecret)
	mux.HandleFunc("PUT /v1/secrets/{path...}", s.putSecret)
	mux.HandleFunc("DELETE /v1/secrets/{path...}", s.deleteSecret)
	mux.HandleFunc("GET /v1/secrets", s.listSecrets)
	mux.HandleFunc("GET /v1/secrets-browser", s.browseSecrets)
	mux.HandleFunc("GET /v1/mounts", s.listMounts)
	mux.HandleFunc("GET /v1/mounts/managed", s.listManagedMounts)
	mux.HandleFunc("POST /v1/mounts", s.createMount)
	mux.HandleFunc("DELETE /v1/mounts", s.softDeleteMount)
	mux.HandleFunc("PUT /v1/mounts/restore", s.restoreMount)
	mux.HandleFunc("GET /v1/session", s.webSession)
	mux.HandleFunc("POST /v1/tokens", s.createAPIToken)
	mux.HandleFunc("GET /v1/tokens", s.listAPITokens)
	mux.HandleFunc("DELETE /v1/tokens/{id}", s.revokeAPIToken)
	mux.HandleFunc("POST /v1/tokens/{id}/certificate", s.issueAPITokenCertificate)
	mux.HandleFunc("GET /v1/settings", s.getSettings)
	mux.HandleFunc("PUT /v1/settings", s.updateSettings)
	mux.HandleFunc("GET /v1/settings/blocked-login-ips", s.listBlockedLoginIPs)
	mux.HandleFunc("DELETE /v1/settings/blocked-login-ips/{ip}", s.unblockLoginIP)
	mux.HandleFunc("GET /v1/backup", s.listServerBackups)
	mux.HandleFunc("POST /v1/backup", s.createServerBackupNow)
	mux.HandleFunc("POST /v1/backup/restore", s.restoreServerBackup)
	mux.HandleFunc("GET /v1/backup/databases", s.listDatabasesForVerification)
	mux.HandleFunc("POST /v1/backup/verify-database", s.verifyDatabase)
	mux.HandleFunc("GET /v1/backup/verify-database/{id}", s.getDatabaseVerification)
	mux.HandleFunc("GET /v1/backup/settings", s.getBackupSettings)
	mux.HandleFunc("PUT /v1/backup/settings", s.updateBackupSettings)
	mux.HandleFunc("POST /v1/backup/s3/test", s.testS3Connection)
	mux.HandleFunc("GET /v1/operators", s.listOperators)
	mux.HandleFunc("GET /v1/operators/details", s.listOperatorDetails)
	mux.HandleFunc("POST /v1/operators", s.createOperator)
	mux.HandleFunc("DELETE /v1/operators", s.deleteOperator)
	mux.HandleFunc("POST /v1/operators/password", s.resetOperatorPassword)
	mux.HandleFunc("PATCH /v1/operators/lock", s.setOperatorLock)
	mux.HandleFunc("DELETE /v1/operators/totp", s.removeOperatorTOTP)
	mux.HandleFunc("PUT /v1/operators/mounts", s.updateOperatorSecretMounts)
	mux.HandleFunc("PUT /v1/tokens/{id}/mounts", s.updateAPITokenSecretMounts)
	mux.HandleFunc("GET /v1/account/totp", s.getAccountTOTP)
	mux.HandleFunc("POST /v1/account/totp/setup", s.setupAccountTOTP)
	mux.HandleFunc("POST /v1/account/totp/enable", s.enableAccountTOTP)
	mux.HandleFunc("POST /v1/account/totp/recovery-codes", s.regenerateAccountRecoveryCodes)
	mux.HandleFunc("DELETE /v1/account/totp", s.disableAccountTOTP)
	mux.HandleFunc("POST /v1/account/password", s.changeAccountPassword)
	mux.HandleFunc("GET /v1/account/timezone", s.getAccountTimezone)
	mux.HandleFunc("GET /v1/account/timezones", s.listAccountTimezones)
	mux.HandleFunc("PUT /v1/account/timezone", s.updateAccountTimezone)
	mux.HandleFunc("GET /v1/audit/years", s.listAuditYears)
	mux.HandleFunc("GET /v1/audit/verify", s.verifyAuditIntegrity)
	mux.HandleFunc("GET /v1/audit", s.listAuditEvents)

	// API endpoints: require bearer/X-Vault-Token authentication.
	mux.HandleFunc("GET /api/health", s.health)
	mux.HandleFunc("POST /api/v1/auth/ldap/login/{username}", s.loginLDAP)
	mux.HandleFunc("PUT /api/v1/auth/ldap/login/{username}", s.loginLDAP)
	mux.HandleFunc("GET /api/v1/{route...}", s.routeKVAPI)
	mux.HandleFunc("PUT /api/v1/{route...}", s.routeKVAPI)
	mux.HandleFunc("DELETE /api/v1/{route...}", s.routeKVAPI)
	mux.HandleFunc("PATCH /api/v1/{route...}", s.routeKVAPI)
	mux.HandleFunc("LIST /api/v1/{route...}", s.routeKVAPI)
	mux.HandleFunc("POST /api/v1/{route...}", s.routeKVAPI)

	mux.HandleFunc("/", s.serveHome)

	handler := s.withAccessLogging(s.middleware(mux), s.logWriter, config.LogAPIDBMetrics, s.logWriter.accessLoggingEnabled)
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientAuth: tls.VerifyClientCertIfGiven,
	}
	s.serverCerts.configureTLS(tlsConfig)
	clientCAs := x509.NewCertPool()
	if strings.TrimSpace(config.MTLSCACertPath) != "" {
		clientCAs = config.MTLSCAPool
		tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
		log.Printf("Vault server HTTPS mutual TLS enabled using client CA %s", config.MTLSCACertPath)
	}
	clientCAs.AddCert(s.clientCA.certificate)
	tlsConfig.ClientCAs = clientCAs
	httpErrorLog := log.New(httpErrorLogWriter{output: s.logWriter}, "", log.LstdFlags)
	httpsServer := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      serverWriteTimeout,
		IdleTimeout:       60 * time.Second,
		TLSConfig:         tlsConfig,
		ErrorLog:          httpErrorLog,
	}
	httpServer := &http.Server{
		Handler:           s.serverCerts.HTTPHandler(handler),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      serverWriteTimeout,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          httpErrorLog,
	}
	return httpsServer, httpServer
}

func startServer(config serverConfig, s *server, httpsServer, httpServer *http.Server) error {
	httpsListener, err := net.Listen("tcp", config.Addr)
	if err != nil {
		return err
	}
	var httpListener net.Listener
	if config.HTTPAddr != "" {
		httpListener, err = net.Listen("tcp", config.HTTPAddr)
		if err != nil {
			_ = httpsListener.Close()
			return err
		}
	}
	if err := s.startBackupScheduler(); err != nil {
		_ = httpsListener.Close()
		if httpListener != nil {
			_ = httpListener.Close()
		}
		return err
	}
	defer func() {
		if err := s.stopBackupScheduler(); err != nil {
			log.Printf("ERROR: could not stop backup scheduler cleanly: %v", err)
		}
	}()

	if s.setupKey != "" {
		fmt.Printf("Vault setup key: %s\n", s.setupKey)
	}
	log.Printf("Vault server listening on %s (app DB: %s; secrets DB: %s; audit: %s)", config.Addr, config.DBPath, config.SecretsDBPath, config.AuditDBPath)
	log.Printf("Vault server serving HTTPS on %s", config.Addr)
	if httpListener != nil {
		log.Printf("Vault server serving HTTP on %s", config.HTTPAddr)
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)

	errs := make(chan error, 2)
	go func() { errs <- httpsServer.ServeTLS(httpsListener, "", "") }()
	if httpListener != nil {
		go func() { errs <- httpServer.Serve(httpListener) }()
	}

	select {
	case sig := <-signals:
		log.Printf("Shutdown signal %s received", sig)
		servers := []*http.Server{httpsServer}
		if httpListener != nil {
			servers = append(servers, httpServer)
		}
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := shutdownServers(ctx, servers); err != nil {
			log.Printf("Graceful shutdown incomplete: %v", err)
		}
		<-errs
		if httpListener != nil {
			<-errs
		}
		log.Printf("Vault server shut down")
	case err := <-errs:
		servers := []*http.Server{httpsServer}
		if httpListener != nil {
			servers = append(servers, httpServer)
		}
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		shutdownErr := shutdownServers(ctx, servers)
		cancel()
		if shutdownErr != nil {
			log.Printf("Server cleanup failed: %v", shutdownErr)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("Vault server stopped unexpectedly: %w", err)
		}
	}
	return nil
}

func (s *server) closeDatabases() error {
	var failures []error
	if s.operatorDB != nil {
		if err := s.operatorDB.Close(); err != nil {
			failures = append(failures, fmt.Errorf("close operator database: %w", err))
		}
	}
	if s.auditStore != nil {
		if err := s.auditStore.Close(); err != nil {
			failures = append(failures, fmt.Errorf("close audit store: %w", err))
		}
	}
	if s.secretsDB != nil {
		if err := s.secretsDB.Close(); err != nil {
			failures = append(failures, fmt.Errorf("close secrets database: %w", err))
		}
	}
	if s.db != nil {
		if err := s.db.Close(); err != nil {
			failures = append(failures, fmt.Errorf("close application database: %w", err))
		}
	}
	return errors.Join(failures...)
}

func shutdownServers(ctx context.Context, servers []*http.Server) error {
	results := make(chan error, len(servers))
	for _, server := range servers {
		go func(server *http.Server) {
			if err := server.Shutdown(ctx); err != nil {
				if closeErr := server.Close(); closeErr != nil && !errors.Is(closeErr, http.ErrServerClosed) {
					results <- errors.Join(err, closeErr)
					return
				}
				results <- err
				return
			}
			results <- nil
		}(server)
	}
	var failures []error
	for range servers {
		if err := <-results; err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}
