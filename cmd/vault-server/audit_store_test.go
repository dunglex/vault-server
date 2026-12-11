package main

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

const auditTestPassword = "test-audit-database-password"

func TestAnnualAuditDatabasesUseDifferentKeys(t *testing.T) {
	basePath := filepath.Join(t.TempDir(), "audit.db")
	currentYear := time.Now().UTC().Year()
	currentPath := annualAuditPath(basePath, currentYear)
	pastPath := annualAuditPath(basePath, currentYear-1)
	for _, path := range []string{currentPath, pastPath} {
		db, err := openAuditDatabase(path, auditTestPassword)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
	currentKey, err := loadOrCreateKey(currentPath+".key", auditTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	pastKey, err := loadOrCreateKey(pastPath+".key", auditTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(currentKey, pastKey) {
		t.Fatal("annual audit databases reused the same encryption key")
	}
}

func TestLegacyAuditFilesMoveIntoAuditDirectoryAndRemainReadable(t *testing.T) {
	dir := t.TempDir()
	oldBasePath := filepath.Join(dir, "audit.db")
	newBasePath := filepath.Join(dir, "data", "audit", "audit.db")
	year := time.Now().UTC().Year() - 2
	oldAnnualPath := annualAuditPath(oldBasePath, year)
	legacyDB, err := sql.Open("sqlite3", oldAnnualPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacyDB.Exec(`CREATE TABLE audit_events (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		created_at INTEGER NOT NULL,
		action TEXT NOT NULL,
		outcome TEXT NOT NULL,
		actor TEXT NOT NULL,
		client_ip TEXT NOT NULL,
		source TEXT NOT NULL,
		resource TEXT NOT NULL,
		detail TEXT NOT NULL
	)`); err != nil {
		t.Fatal(err)
	}
	createdAt := time.Date(year, time.January, 2, 0, 0, 0, 0, time.UTC).Unix()
	if _, err := legacyDB.Exec(`
		INSERT INTO audit_events(created_at, action, outcome, actor, client_ip, source, resource, detail)
		VALUES (?, 'read', 'success', 'admin', '127.0.0.1', 'web', 'migrated', '')`, createdAt); err != nil {
		t.Fatal(err)
	}
	if err := legacyDB.Close(); err != nil {
		t.Fatal(err)
	}

	if err := migrateLegacyAuditDirectory(oldBasePath, newBasePath); err != nil {
		t.Fatal(err)
	}
	movedPath := annualAuditPath(newBasePath, year)
	if _, err := os.Stat(oldAnnualPath); !os.IsNotExist(err) {
		t.Fatalf("legacy annual audit database still exists: %v", err)
	}
	store, err := openAnnualAuditStore(newBasePath, auditTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var count int
	if err := store.withYear(year, func(db *sql.DB) error {
		return db.QueryRow("SELECT COUNT(*) FROM audit_events WHERE resource = 'migrated'").Scan(&count)
	}); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("migrated event count = %d, want 1", count)
	}
	if plaintext, err := isPlaintextSQLite(movedPath); err != nil || plaintext {
		t.Fatalf("moved annual audit database plaintext=%v err=%v", plaintext, err)
	}
}

func TestAnnualAuditStoreMigratesLegacyEventsAndSealsPastYears(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "audit.db")
	legacyDB, err := sql.Open("sqlite3", basePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacyDB.Exec(`CREATE TABLE audit_events (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		created_at INTEGER NOT NULL,
		action TEXT NOT NULL,
		outcome TEXT NOT NULL,
		actor TEXT NOT NULL,
		client_ip TEXT NOT NULL,
		source TEXT NOT NULL,
		resource TEXT NOT NULL,
		detail TEXT NOT NULL
	)`); err != nil {
		t.Fatal(err)
	}
	pastYearTime := time.Date(time.Now().UTC().Year()-1, time.January, 2, 3, 4, 5, 0, time.UTC)
	if _, err := legacyDB.Exec(`
		INSERT INTO audit_events(created_at, action, outcome, actor, client_ip, source, resource, detail)
		VALUES (?, 'read', 'success', 'admin', '127.0.0.1', 'web', 'secret', '')`,
		pastYearTime.Unix(),
	); err != nil {
		t.Fatal(err)
	}
	if err := legacyDB.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := openAnnualAuditStore(basePath, auditTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := os.Stat(basePath); !os.IsNotExist(err) {
		t.Fatalf("legacy plaintext audit database still exists: %v", err)
	}
	annualPath := annualAuditPath(basePath, pastYearTime.Year())
	if plaintext, err := isPlaintextSQLite(annualPath); err != nil || plaintext {
		t.Fatalf("migrated annual database plaintext=%v err=%v", plaintext, err)
	}
	if info, err := os.Stat(annualPath + ".key"); err != nil {
		t.Fatal(err)
	} else if info.Mode().Perm() != 0600 {
		t.Fatalf("annual audit key permissions = %04o, want 0600", info.Mode().Perm())
	}

	pastYear := pastYearTime.Year()
	var migratedCount int
	if err := store.withYear(pastYear, func(db *sql.DB) error {
		return db.QueryRow("SELECT COUNT(*) FROM audit_events WHERE resource = 'secret'").Scan(&migratedCount)
	}); err != nil {
		t.Fatalf("read migrated audit events: %v", err)
	}
	if migratedCount != 1 {
		t.Fatalf("migrated event count = %d, want 1", migratedCount)
	}

	if err := store.withYear(pastYear, func(db *sql.DB) error {
		_, err := db.Exec("DELETE FROM audit_events")
		return err
	}); err == nil {
		t.Fatal("expected archived audit database to reject writes")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = openAnnualAuditStore(basePath, auditTestPassword)
	if err != nil {
		t.Fatalf("reopen annual audit store: %v", err)
	}
	defer store.Close()
	migratedCount = 0
	if err := store.withYear(pastYear, func(db *sql.DB) error {
		return db.QueryRow("SELECT COUNT(*) FROM audit_events WHERE resource = 'secret'").Scan(&migratedCount)
	}); err != nil {
		t.Fatalf("read migrated events after restart: %v", err)
	}
	if migratedCount != 1 {
		t.Fatalf("migrated event count after restart = %d, want 1", migratedCount)
	}
}

func TestAnnualAuditStoreMigratesEncryptedLegacyDatabase(t *testing.T) {
	basePath := filepath.Join(t.TempDir(), "audit.db")
	legacyDB, err := openAuditDatabase(basePath, auditTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	createdAt := time.Date(time.Now().UTC().Year()-1, time.January, 2, 3, 4, 5, 0, time.UTC).Unix()
	if _, err := legacyDB.Exec(`
		INSERT INTO audit_events(created_at, action, outcome, actor, client_ip, source, resource, detail)
		VALUES (?, 'read', 'success', 'admin', '127.0.0.1', 'web', 'encrypted-legacy', '')`,
		createdAt,
	); err != nil {
		t.Fatal(err)
	}
	if err := legacyDB.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := openAnnualAuditStore(basePath, auditTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := os.Stat(basePath); !os.IsNotExist(err) {
		t.Fatalf("legacy encrypted audit database still exists: %v", err)
	}
	var count int
	if err := store.withYear(time.Unix(createdAt, 0).UTC().Year(), func(db *sql.DB) error {
		return db.QueryRow("SELECT COUNT(*) FROM audit_events WHERE resource = 'encrypted-legacy'").Scan(&count)
	}); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("migrated encrypted legacy event count = %d, want 1", count)
	}
}

func TestAnnualAuditStoreRecordsInCurrentYearFile(t *testing.T) {
	store, err := openAnnualAuditStore(filepath.Join(t.TempDir(), "audit.db"), auditTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Now().UTC().Unix()
	if err := store.Record(now, "login", "success", "admin", "127.0.0.1", "web", "", ""); err != nil {
		t.Fatal(err)
	}
	year := time.Unix(now, 0).UTC().Year()
	if err := store.withYear(year, func(db *sql.DB) error {
		var count int
		if err := db.QueryRow("SELECT COUNT(*) FROM audit_events WHERE action = 'login'").Scan(&count); err != nil {
			return err
		}
		if count != 1 {
			t.Errorf("current-year audit event count = %d, want 1", count)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestAuditRecordMeasuresQueueAndBatchWrite(t *testing.T) {
	store, err := openAnnualAuditStore(filepath.Join(t.TempDir(), "audit.db"), auditTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	metrics := &requestDBMetrics{}
	request := httptest.NewRequest("GET", "/api/v1/kv/metadata", nil).
		WithContext(context.WithValue(context.Background(), requestDBMetricsKey{}, metrics))
	now := time.Now().UTC().Unix()
	if err := store.recordForRequest(request, now, "list", "success", "admin", "127.0.0.1", "api", "kv", ""); err != nil {
		t.Fatal(err)
	}

	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	if metrics.queryCount != 1 {
		t.Fatalf("audit SQL query count = %d, want 1", metrics.queryCount)
	}
	for _, operation := range []string{"audit_queue_wait", "audit_batch_write"} {
		if _, ok := metrics.operations[operation]; !ok {
			t.Errorf("missing %q duration in request metrics", operation)
		}
	}
}

func TestAuditStoreSynchronouslyPersistsConcurrentRecords(t *testing.T) {
	store, err := openAnnualAuditStore(filepath.Join(t.TempDir(), "audit.db"), auditTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	const eventCount = 32
	now := time.Now().UTC().Unix()
	errors := make(chan error, eventCount)
	var writers sync.WaitGroup
	for index := 0; index < eventCount; index++ {
		writers.Add(1)
		go func(index int) {
			defer writers.Done()
			errors <- store.Record(now, "batch_test", "success", fmt.Sprintf("actor-%d", index), "127.0.0.1", "api", "kv", "")
		}(index)
	}
	writers.Wait()
	close(errors)
	for err := range errors {
		if err != nil {
			t.Errorf("write concurrent audit event: %v", err)
		}
	}

	year := time.Unix(now, 0).UTC().Year()
	if err := store.withYear(year, func(db *sql.DB) error {
		var count int
		if err := db.QueryRow("SELECT COUNT(*) FROM audit_events WHERE action = 'batch_test'").Scan(&count); err != nil {
			return err
		}
		if count != eventCount {
			t.Errorf("persisted audit event count = %d, want %d", count, eventCount)
		}
		return nil
	}); err != nil {
		t.Fatalf("read persisted audit events: %v", err)
	}
}

func TestAuditStoreVerifiesIntegrityAndDetectsTampering(t *testing.T) {
	basePath := filepath.Join(t.TempDir(), "audit.db")
	store, err := openAnnualAuditStore(basePath, auditTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for index := 0; index < 3; index++ {
		if err := store.Record(
			now.Unix(),
			"integrity_test",
			"success",
			fmt.Sprintf("actor-%d", index),
			"127.0.0.1",
			"api",
			"kv/app/database",
			"",
		); err != nil {
			_ = store.Close()
			t.Fatal(err)
		}
	}
	result, err := store.VerifyYear(now.Year())
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	if !result.Valid || result.RecordCount != 3 || result.LastSequence != 3 {
		_ = store.Close()
		t.Fatalf("initial audit verification = %+v", result)
	}
	if err := store.withYear(now.Year(), func(db *sql.DB) error {
		_, err := db.Exec("UPDATE audit_events SET outcome = 'failure' WHERE event_sequence = 2")
		return err
	}); err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	result, err = store.VerifyYear(now.Year())
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	if result.Valid || result.FailureSequence != 2 || result.Failure != "audit event record hash does not match" {
		_ = store.Close()
		t.Fatalf("tampered audit verification = %+v", result)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openAnnualAuditStore(basePath, auditTestPassword)
	if err != nil {
		t.Fatalf("startup unexpectedly verified audit chain: %v", err)
	}
	result, err = reopened.VerifyYear(now.Year())
	_ = reopened.Close()
	if err != nil {
		t.Fatal(err)
	}
	if result.Valid || result.FailureSequence != 2 {
		t.Fatalf("manual verification after reopen = %+v", result)
	}
}

func TestAuditStoreMigratesExistingEventsIntoIntegrityChain(t *testing.T) {
	basePath := filepath.Join(t.TempDir(), "audit.db")
	year := time.Now().UTC().Year() - 1
	path := annualAuditPath(basePath, year)
	db, err := openAuditDatabase(path, auditTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
		INSERT INTO audit_events(created_at, action, outcome, actor, client_ip, source, resource, detail)
		VALUES (?, 'read', 'success', 'legacy-actor', '127.0.0.1', 'web', 'kv/app/database', '')`,
		time.Date(year, time.January, 2, 3, 0, 0, 0, time.UTC).Unix(),
	); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := openAnnualAuditStore(basePath, auditTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	result, err := store.VerifyYear(year)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Valid || result.RecordCount != 1 || result.FirstSequence != 1 {
		t.Fatalf("migrated audit verification = %+v", result)
	}
}
