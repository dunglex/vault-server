package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"vault-server/internal/backup"
)

type serverBackupConfig struct {
	dataDir        string
	backupDir      string
	dbPath         string
	secretsDBPath  string
	operatorDBPath string
	auditDBPath    string
	dbPassword     string
	masterKey      []byte
	secretsKey     []byte
	operatorKey    []byte
	allowPlaintext bool
}

type serverBackupMetadata = backup.Metadata
type serverBackupSummary = backup.Summary

const serverBackupLastSetting = backup.LastSuccessSetting

func readServerBackupSummary(path, name string, modifiedAt time.Time) (serverBackupSummary, error) {
	return backup.ReadSummary(path, name, modifiedAt)
}

func validateServerBackupCron(expression string) error {
	return backup.ValidateCron(expression)
}

func backupConfig(config serverBackupConfig) backup.Config {
	return backup.Config{
		DataDir:        config.dataDir,
		BackupDir:      config.backupDir,
		DBPath:         config.dbPath,
		SecretsDBPath:  config.secretsDBPath,
		OperatorDBPath: config.operatorDBPath,
		AuditDBPath:    config.auditDBPath,
		MasterKey:      config.masterKey,
		SecretsKey:     config.secretsKey,
		OperatorKey:    config.operatorKey,
		AllowPlaintext: config.allowPlaintext,
	}
}

func createServerDataBackupWithMetadata(dataDir, backupDir string, metadata serverBackupMetadata) (string, error) {
	return backup.CreateWithMetadata(dataDir, backupDir, metadata)
}

func pruneServerBackups(directory string, cutoff time.Time) error {
	return backup.Prune(directory, cutoff)
}

func (s *server) newServerBackupHandler() *backup.Handler {
	return backup.NewHandler(s.db, backupConfig(s.backupConfig), backup.Dependencies{
		RequireAdmin:     s.requireAdmin,
		RequestHTTPS:     s.requestIsHTTPS,
		Enabled:          func() bool { return s.backupEnabled },
		Audit:            func(r *http.Request, action, outcome, detail string) { s.recordServerBackupAudit(r, outcome, detail) },
		Metadata:         s.serverBackupMetadata,
		CloseDatabases:   s.closeDatabaseFiles,
		ReopenDatabases:  s.reopenDatabaseFiles,
		BeginMaintenance: s.beginMaintenance,
		EndMaintenance:   s.endMaintenance,
		FailMaintenance:  s.failMaintenance,
		SaveSuccess:      s.saveServerBackupSuccess,
	})
}

func (s *server) backupHandlerOrNew() *backup.Handler {
	if s.backupHandler != nil {
		return s.backupHandler
	}
	s.backupHandler = s.newServerBackupHandler()
	return s.backupHandler
}

func (s *server) refreshServerBackupConfig() {
	if s.backupHandler != nil {
		s.backupHandler.SetConfig(backupConfig(s.backupConfig))
	}
}

func (s *server) recordServerBackupAudit(r *http.Request, outcome, detail string) {
	if s.auditStore == nil {
		return
	}
	actor, source, clientIP := "system", "system", ""
	if r != nil {
		actor = s.auditRequestActor(r, "web")
		source = "web"
		clientIP = s.clientIP(r)
	}
	if err := s.auditStore.Record(
		time.Now().UTC().Unix(), "server_backup", outcome, actor, clientIP, source, "server-backup", detail,
	); err != nil {
		log.Printf("WARNING: could not write server backup audit event %s: %v", outcome, err)
	}
}

func (s *server) getBackupSettings(w http.ResponseWriter, r *http.Request) {
	s.backupHandlerOrNew().GetSettings(w, r)
}

func (s *server) updateBackupSettings(w http.ResponseWriter, r *http.Request) {
	s.backupHandlerOrNew().UpdateSettings(w, r)
}

func (s *server) testS3Connection(w http.ResponseWriter, r *http.Request) {
	s.backupHandlerOrNew().TestS3(w, r)
}

func (s *server) listServerBackups(w http.ResponseWriter, r *http.Request) {
	s.backupHandlerOrNew().List(w, r)
}

func (s *server) createServerBackupNow(w http.ResponseWriter, r *http.Request) {
	s.backupHandlerOrNew().Create(w, r)
}

func (s *server) restoreServerBackup(w http.ResponseWriter, r *http.Request) {
	s.backupHandlerOrNew().Restore(w, r)
}

type databaseVerificationTarget struct {
	Database  string `json:"database"`
	Partition string `json:"partition,omitempty"`
}

type databaseVerificationResult struct {
	Database  string `json:"database"`
	Partition string `json:"partition,omitempty"`
	Valid     bool   `json:"valid"`
	Duration  string `json:"duration"`
	Detail    string `json:"detail,omitempty"`
}

type databaseVerificationJob struct {
	ID        string                      `json:"id"`
	Status    string                      `json:"status"`
	Target    databaseVerificationTarget  `json:"target"`
	Result    *databaseVerificationResult `json:"result,omitempty"`
	CreatedAt time.Time                   `json:"-"`
}

func (s *server) listDatabasesForVerification(w http.ResponseWriter, r *http.Request) {
	if !s.backupEnabled {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "backup management is not enabled"})
		return
	}
	if !s.requireAdmin(w, r) {
		return
	}

	databases := []databaseVerificationTarget{
		{Database: "application"},
		{Database: "secrets"},
	}
	if s.operatorDB != nil {
		databases = append(databases, databaseVerificationTarget{Database: "operator"})
	}
	if s.auditStore != nil {
		partitions, err := s.auditStore.AvailablePartitions()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list audit databases"})
			return
		}
		for _, partition := range partitions {
			databases = append(databases, databaseVerificationTarget{
				Database:  "audit",
				Partition: partition,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"databases": databases})
}

func (s *server) verifyDatabase(w http.ResponseWriter, r *http.Request) {
	if !s.backupEnabled {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "backup management is not enabled"})
		return
	}
	if !s.requireAdmin(w, r) {
		return
	}
	if !s.requestIsHTTPS(r) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "HTTPS is required to verify databases"})
		return
	}

	var target databaseVerificationTarget
	if err := json.NewDecoder(r.Body).Decode(&target); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid database verification request"})
		return
	}

	job := &databaseVerificationJob{
		ID:        fmt.Sprintf("%x", time.Now().UnixNano()),
		Status:    "running",
		Target:    target,
		CreatedAt: time.Now(),
	}
	if err := s.validateDatabaseVerificationTarget(target); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	s.verificationMu.Lock()
	if s.verificationJobs == nil {
		s.verificationJobs = make(map[string]*databaseVerificationJob)
	}
	for id, existing := range s.verificationJobs {
		if existing.CreatedAt.Add(time.Hour).Before(time.Now()) {
			delete(s.verificationJobs, id)
		}
	}
	s.verificationJobs[job.ID] = job
	s.verificationMu.Unlock()

	writeJSON(w, http.StatusAccepted, job)
	go s.runDatabaseVerification(job)
}

func (s *server) getDatabaseVerification(w http.ResponseWriter, r *http.Request) {
	if !s.backupEnabled {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "backup management is not enabled"})
		return
	}
	if !s.requireAdmin(w, r) {
		return
	}
	id := r.PathValue("id")
	s.verificationMu.Lock()
	job, ok := s.verificationJobs[id]
	snapshot := databaseVerificationJob{}
	if ok {
		snapshot = *job
	}
	s.verificationMu.Unlock()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "database verification job not found"})
		return
	}
	writeJSON(w, http.StatusOK, snapshot)
}

func (s *server) validateDatabaseVerificationTarget(target databaseVerificationTarget) error {
	switch target.Database {
	case "application", "secrets":
		if target.Partition != "" {
			return fmt.Errorf("invalid database verification target")
		}
	case "operator":
		if s.operatorDB == nil || target.Partition != "" {
			return fmt.Errorf("invalid operator database verification target")
		}
	case "audit":
		if s.auditStore == nil || target.Partition == "" {
			return fmt.Errorf("invalid audit database partition")
		}
		partitions, err := s.auditStore.AvailablePartitions()
		if err != nil {
			return fmt.Errorf("could not list audit partitions: %w", err)
		}
		for _, partition := range partitions {
			if partition == target.Partition {
				return nil
			}
		}
		return fmt.Errorf("audit database partition not found")
	default:
		return fmt.Errorf("invalid database verification target")
	}
	return nil
}

func (s *server) runDatabaseVerification(job *databaseVerificationJob) {
	target := job.Target
	result := databaseVerificationResult{
		Database:  target.Database,
		Partition: target.Partition,
	}
	switch target.Database {
	case "application", "secrets", "operator":
		var db *sql.DB
		switch target.Database {
		case "application":
			db = s.db
		case "secrets":
			db = s.secretsDB
		case "operator":
			db = s.operatorDB
		}
		started := time.Now()
		err := verifyDatabaseIntegrity(db, target.Database)
		result.Valid = err == nil
		result.Duration = time.Since(started).String()
		if err != nil {
			result.Detail = err.Error()
		}
	case "audit":
		started := time.Now()
		verification, err := s.auditStore.VerifyPartition(target.Partition)
		result.Valid = err == nil && verification.Valid
		result.Duration = time.Since(started).String()
		if err != nil {
			result.Detail = err.Error()
		} else if !verification.Valid {
			result.Detail = verification.Failure
		}
	}

	s.verificationMu.Lock()
	job.Result = &result
	job.Status = "completed"
	s.verificationMu.Unlock()
}

func (s *server) serverBackupMetadata(createdAt time.Time) (serverBackupMetadata, error) {
	metadata := serverBackupMetadata{CreatedAt: createdAt.UTC(), SigningKey: s.backupConfig.masterKey}
	if s.operatorDB != nil {
		if err := s.operatorDB.QueryRow("SELECT COUNT(*) FROM accounts WHERE role = 'operator'").Scan(&metadata.Operators); err != nil {
			return serverBackupMetadata{}, fmt.Errorf("count server backup operators: %w", err)
		}
	}
	if err := s.secretsDB.QueryRow("SELECT COUNT(*) FROM secrets").Scan(&metadata.Secrets); err != nil {
		return serverBackupMetadata{}, fmt.Errorf("count server backup secrets: %w", err)
	}
	if err := s.db.QueryRow("SELECT COUNT(*) FROM api_tokens").Scan(&metadata.APITokens); err != nil {
		return serverBackupMetadata{}, fmt.Errorf("count server backup API tokens: %w", err)
	}
	return metadata, nil
}

func (s *server) startBackupScheduler() error {
	handler := s.backupHandlerOrNew()
	if err := handler.StartScheduler(); err != nil {
		return err
	}
	s.backupCron = handler.Scheduler()
	return nil
}

func (s *server) stopBackupScheduler() error {
	return s.backupHandlerOrNew().StopScheduler()
}

func (s *server) closeDatabaseFiles() error {
	var failures []error
	if s.auditStore != nil {
		if err := s.auditStore.Close(); err != nil {
			failures = append(failures, fmt.Errorf("close audit database: %w", err))
		}
		s.auditStore = nil
	}
	if s.secretsDB != nil {
		if err := s.secretsDB.Close(); err != nil {
			failures = append(failures, fmt.Errorf("close secrets database: %w", err))
		}
		s.secretsDB = nil
	}
	if s.operatorDB != nil {
		if err := s.operatorDB.Close(); err != nil {
			failures = append(failures, fmt.Errorf("close operator database: %w", err))
		}
		s.operatorDB = nil
	}
	if s.db != nil {
		if err := s.db.Close(); err != nil {
			failures = append(failures, fmt.Errorf("close application database: %w", err))
		}
		s.db = nil
	}
	return errors.Join(failures...)
}

func (s *server) reopenDatabaseFiles() error {
	db, _, err := openDatabaseWithOptions(s.backupConfig.dbPath, s.backupConfig.masterKey, s.backupConfig.allowPlaintext)
	if err != nil {
		return fmt.Errorf("reopen application database: %w", err)
	}
	secretsDB, _, err := openDatabaseWithOptions(s.backupConfig.secretsDBPath, s.backupConfig.secretsKey, false)
	if err != nil {
		_ = db.Close()
		return fmt.Errorf("reopen secrets database: %w", err)
	}
	var operatorDB *sql.DB
	if s.backupConfig.operatorDBPath != "" {
		operatorDB, _, err = openDatabaseWithOptions(s.backupConfig.operatorDBPath, s.backupConfig.operatorKey, false)
		if err != nil {
			_ = db.Close()
			_ = secretsDB.Close()
			return fmt.Errorf("reopen operator database: %w", err)
		}
	}
	auditPeriod, err := readAuditPeriod(db)
	if err != nil {
		_ = db.Close()
		_ = secretsDB.Close()
		if operatorDB != nil {
			_ = operatorDB.Close()
		}
		return err
	}
	auditStore, err := openAuditStore(s.backupConfig.auditDBPath, s.backupConfig.dbPassword, auditPeriod)
	if err != nil {
		_ = db.Close()
		_ = secretsDB.Close()
		if operatorDB != nil {
			_ = operatorDB.Close()
		}
		return fmt.Errorf("reopen audit database: %w", err)
	}
	s.db = db
	s.secretsDB = secretsDB
	s.operatorDB = operatorDB
	if operatorDB != nil {
		s.operatorHandler = s.newOperatorHandler()
	}
	s.auditStore = auditStore
	if s.backupHandler == nil {
		s.backupHandler = s.newServerBackupHandler()
	} else {
		s.backupHandler.SetDB(db)
	}
	return nil
}

func (s *server) saveServerBackupSuccess(at time.Time) error {
	_, err := s.db.Exec(
		"INSERT INTO server_settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
		serverBackupLastSetting,
		at.UTC().Format(time.RFC3339),
	)
	return err
}
