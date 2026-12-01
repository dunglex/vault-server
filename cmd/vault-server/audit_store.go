package main

import (
	"database/sql"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	auditBatchMaxEvents = 64
	auditBatchWindow    = 2 * time.Millisecond
	auditQueueCapacity  = 1024
	auditInsertSQL      = `INSERT INTO audit_events(
		created_at, action, outcome, actor, client_ip, source, resource, detail,
		event_sequence, previous_hash, record_hash
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
)

type auditStore struct {
	mu            sync.Mutex
	submitMu      sync.RWMutex
	closeOnce     sync.Once
	basePath      string
	password      string
	activeDB      *sql.DB
	activeYear    int
	writeQueue    chan *auditWriteRequest
	writerDone    chan struct{}
	integrityKey  []byte
	chainSequence int64
	chainHash     string
	closed        bool
	closeErr      error
}

type auditWriteRequest struct {
	createdAt int64
	action    string
	outcome   string
	actor     string
	clientIP  string
	source    string
	resource  string
	detail    string
	queuedAt  time.Time
	result    chan auditWriteResult
}

type auditWriteResult struct {
	err          error
	queueWait    time.Duration
	rotationTime time.Duration
	writeTime    time.Duration
	queryCount   int
}

func openAnnualAuditStore(basePath, password string) (*auditStore, error) {
	if err := os.MkdirAll(filepath.Dir(basePath), 0700); err != nil {
		return nil, fmt.Errorf("create audit database directory: %w", err)
	}
	if err := os.Chmod(filepath.Dir(basePath), 0700); err != nil {
		log.Printf("WARNING: could not restrict audit database directory permissions: %v", err)
	}
	if err := migratePlaintextAnnualAuditDatabases(basePath, password); err != nil {
		return nil, err
	}
	if err := migrateLegacyAuditDatabase(basePath, password); err != nil {
		return nil, err
	}
	if err := prepareAnnualAuditIntegrity(basePath, password); err != nil {
		return nil, fmt.Errorf("prepare audit integrity chain: %w", err)
	}

	year := time.Now().UTC().Year()
	path := annualAuditPath(basePath, year)
	if err := os.Chmod(path, 0600); err != nil && !os.IsNotExist(err) {
		log.Printf("WARNING: could not restrict active audit database permissions: %v", err)
	}
	db, err := openAuditDatabase(path, password)
	if err != nil {
		return nil, fmt.Errorf("open active audit database for %d: %w", year, err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		log.Printf("WARNING: could not restrict active audit database permissions after opening: %v", err)
	}
	key, err := loadAuditDatabaseKey(path, password)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	chain, err := prepareAuditDatabaseIntegrity(db, key)
	if err != nil {
		_ = db.Close()
		return nil, err
	}

	store := &auditStore{
		basePath:      basePath,
		password:      password,
		activeDB:      db,
		activeYear:    year,
		writeQueue:    make(chan *auditWriteRequest, auditQueueCapacity),
		writerDone:    make(chan struct{}),
		integrityKey:  deriveAuditIntegrityKey(key),
		chainSequence: chain.Sequence,
		chainHash:     chain.Hash,
	}
	go store.runAuditWriter()
	if err := store.sealOlderDatabases(year); err != nil {
		_ = store.Close()
		return nil, err
	}
	return store, nil
}

func annualAuditPath(basePath string, year int) string {
	extension := filepath.Ext(basePath)
	name := strings.TrimSuffix(filepath.Base(basePath), extension)
	return filepath.Join(filepath.Dir(basePath), fmt.Sprintf("%s-%04d%s", name, year, extension))
}

func migrateLegacyAuditDirectory(oldBasePath, newBasePath string) error {
	oldDir, err := filepath.Abs(filepath.Dir(oldBasePath))
	if err != nil {
		return fmt.Errorf("resolve legacy audit directory: %w", err)
	}
	newDir, err := filepath.Abs(filepath.Dir(newBasePath))
	if err != nil {
		return fmt.Errorf("resolve audit directory: %w", err)
	}
	if filepath.Clean(oldDir) == filepath.Clean(newDir) {
		return nil
	}

	entries, err := os.ReadDir(oldDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("list legacy audit directory: %w", err)
	}
	oldName := filepath.Base(oldBasePath)
	extension := filepath.Ext(oldName)
	prefix := strings.TrimSuffix(oldName, extension) + "-"
	var databases []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if name == oldName || isAnnualAuditName(name, prefix, extension) {
			databases = append(databases, name)
		}
	}
	if len(databases) == 0 {
		return nil
	}
	if err := os.MkdirAll(newDir, 0700); err != nil {
		return fmt.Errorf("create audit directory: %w", err)
	}
	if err := os.Chmod(newDir, 0700); err != nil {
		return fmt.Errorf("restrict audit directory permissions: %w", err)
	}
	for _, name := range databases {
		source := filepath.Join(oldDir, name)
		destination := filepath.Join(newDir, name)
		for _, suffix := range []string{"", ".key", "-wal", "-shm", "-journal"} {
			from := source + suffix
			if _, err := os.Lstat(from); os.IsNotExist(err) {
				continue
			} else if err != nil {
				return fmt.Errorf("inspect legacy audit file: %w", err)
			}
			to := destination + suffix
			if _, err := os.Lstat(to); err == nil {
				return fmt.Errorf("legacy audit migration conflict: destination %s already exists", to)
			} else if !os.IsNotExist(err) {
				return fmt.Errorf("inspect audit migration destination: %w", err)
			}
		}
	}
	for _, name := range databases {
		source := filepath.Join(oldDir, name)
		destination := filepath.Join(newDir, name)
		for _, suffix := range []string{"", ".key", "-wal", "-shm", "-journal"} {
			from := source + suffix
			if _, err := os.Lstat(from); os.IsNotExist(err) {
				continue
			} else if err != nil {
				return fmt.Errorf("inspect legacy audit file: %w", err)
			}
			to := destination + suffix
			if err := os.Rename(from, to); err != nil {
				return fmt.Errorf("move legacy audit file into audit directory: %w", err)
			}
			if suffix == "" || suffix == ".key" {
				if err := os.Chmod(to, 0600); err != nil {
					return fmt.Errorf("restrict migrated audit file permissions: %w", err)
				}
			}
		}
	}
	return nil
}

func isAnnualAuditName(name, prefix, extension string) bool {
	if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, extension) {
		return false
	}
	year := strings.TrimSuffix(strings.TrimPrefix(name, prefix), extension)
	if len(year) != 4 {
		return false
	}
	_, err := strconv.Atoi(year)
	return err == nil
}

func migrateLegacyAuditDatabase(path, password string) error {
	plaintext, err := isPlaintextSQLite(path)
	if err != nil {
		return fmt.Errorf("inspect legacy audit database: %w", err)
	}
	if !plaintext {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			return nil
		} else if err != nil {
			return fmt.Errorf("inspect legacy audit database: %w", err)
		}
	}
	var legacyDB *sql.DB
	if plaintext {
		legacyDB, err = openPlaintextAuditDatabase(path, true)
	} else {
		legacyDB, err = openAuditDatabaseReadOnly(path, password)
	}
	if err != nil {
		return fmt.Errorf("open legacy audit database: %w", err)
	}
	rows, err := legacyDB.Query(`
		SELECT id, created_at, action, outcome, actor, client_ip, source, resource, detail
		FROM audit_events ORDER BY created_at, id`)
	if err != nil {
		_ = legacyDB.Close()
		return fmt.Errorf("read legacy audit events: %w", err)
	}
	var targetYear int
	var targetDB *sql.DB
	var targetTx *sql.Tx
	closeTarget := func() error {
		if targetTx != nil {
			if err := targetTx.Commit(); err != nil {
				return err
			}
			targetTx = nil
		}
		if targetDB != nil {
			if _, err := targetDB.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
				return err
			}
			err := targetDB.Close()
			targetDB = nil
			return err
		}
		return nil
	}
	for rows.Next() {
		var id, createdAt int64
		var action, outcome, actor, clientIP, source, resource, detail string
		if err := rows.Scan(&id, &createdAt, &action, &outcome, &actor, &clientIP, &source, &resource, &detail); err != nil {
			_ = rows.Close()
			_ = legacyDB.Close()
			_ = closeTarget()
			return fmt.Errorf("scan legacy audit event: %w", err)
		}
		year := time.Unix(createdAt, 0).UTC().Year()
		if targetDB == nil || year != targetYear {
			if err := closeTarget(); err != nil {
				_ = rows.Close()
				_ = legacyDB.Close()
				return fmt.Errorf("commit migrated audit events: %w", err)
			}
			targetYear = year
			targetPath := annualAuditPath(path, year)
			targetDB, err = openAuditDatabase(targetPath, password)
			if err != nil {
				_ = rows.Close()
				_ = legacyDB.Close()
				return fmt.Errorf("open annual audit database for %d: %w", year, err)
			}
			targetTx, err = targetDB.Begin()
			if err != nil {
				_ = rows.Close()
				_ = legacyDB.Close()
				_ = targetDB.Close()
				return fmt.Errorf("begin annual audit migration for %d: %w", year, err)
			}
		}
		result, err := targetTx.Exec(`
			INSERT OR IGNORE INTO audit_events(id, created_at, action, outcome, actor, client_ip, source, resource, detail)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, createdAt, action, outcome, actor, clientIP, source, resource, detail,
		)
		if err != nil {
			_ = rows.Close()
			_ = targetTx.Rollback()
			_ = targetDB.Close()
			return fmt.Errorf("migrate legacy audit event %d: %w", id, err)
		}
		inserted, err := result.RowsAffected()
		if err != nil {
			_ = rows.Close()
			_ = targetTx.Rollback()
			_ = targetDB.Close()
			return fmt.Errorf("check legacy audit event migration: %w", err)
		}
		if inserted == 0 {
			var existingCreatedAt int64
			var existingAction, existingOutcome, existingActor, existingClientIP, existingSource, existingResource, existingDetail string
			err := targetTx.QueryRow(`
				SELECT created_at, action, outcome, actor, client_ip, source, resource, detail
				FROM audit_events WHERE id = ?`, id,
			).Scan(
				&existingCreatedAt, &existingAction, &existingOutcome, &existingActor,
				&existingClientIP, &existingSource, &existingResource, &existingDetail,
			)
			if err != nil {
				_ = rows.Close()
				_ = targetTx.Rollback()
				_ = targetDB.Close()
				return fmt.Errorf("verify existing audit event during migration: %w", err)
			}
			if existingCreatedAt != createdAt || existingAction != action || existingOutcome != outcome ||
				existingActor != actor || existingClientIP != clientIP || existingSource != source ||
				existingResource != resource || existingDetail != detail {
				if _, err := targetTx.Exec(`
					INSERT INTO audit_events(created_at, action, outcome, actor, client_ip, source, resource, detail)
					VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
					createdAt, action, outcome, actor, clientIP, source, resource, detail,
				); err != nil {
					_ = rows.Close()
					_ = targetTx.Rollback()
					_ = targetDB.Close()
					return fmt.Errorf("preserve conflicting legacy audit event: %w", err)
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		_ = legacyDB.Close()
		_ = closeTarget()
		return fmt.Errorf("iterate legacy audit events: %w", err)
	}
	if err := rows.Close(); err != nil {
		_ = legacyDB.Close()
		_ = closeTarget()
		return fmt.Errorf("close legacy audit events: %w", err)
	}
	if err := closeTarget(); err != nil {
		_ = legacyDB.Close()
		return fmt.Errorf("commit migrated audit events: %w", err)
	}
	if err := legacyDB.Close(); err != nil {
		return fmt.Errorf("close legacy audit database: %w", err)
	}
	for _, suffix := range []string{"", "-wal", "-shm", "-journal", ".key"} {
		if err := os.Remove(path + suffix); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove migrated legacy audit file: %w", err)
		}
	}
	return nil
}

func migratePlaintextAnnualAuditDatabases(basePath, password string) error {
	dir := filepath.Dir(basePath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("list audit databases: %w", err)
	}
	baseName := filepath.Base(basePath)
	extension := filepath.Ext(baseName)
	prefix := strings.TrimSuffix(baseName, extension) + "-"
	for _, entry := range entries {
		if entry.IsDir() || !isAnnualAuditName(entry.Name(), prefix, extension) {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		plaintext, err := isPlaintextSQLite(path)
		if err != nil {
			return fmt.Errorf("inspect annual audit database %s: %w", path, err)
		}
		if plaintext {
			if err := encryptLegacyAnnualAuditDatabase(path, password); err != nil {
				return err
			}
		}
	}
	return nil
}

func encryptLegacyAnnualAuditDatabase(path, password string) error {
	key, err := loadOrCreateKey(path+".key", password)
	if err != nil {
		return fmt.Errorf("create annual audit database key: %w", err)
	}
	if err := os.Chmod(path+".key", 0600); err != nil {
		return fmt.Errorf("restrict annual audit database key permissions: %w", err)
	}
	source, err := openPlaintextAuditDatabase(path, true)
	if err != nil {
		return fmt.Errorf("open plaintext annual audit database: %w", err)
	}
	tempPath := path + ".encrypted-tmp"
	if _, err := os.Lstat(tempPath); err == nil {
		_ = source.Close()
		return fmt.Errorf("temporary audit migration file already exists: %s", tempPath)
	} else if !os.IsNotExist(err) {
		_ = source.Close()
		return fmt.Errorf("inspect temporary audit migration file: %w", err)
	}
	target, err := openAuditDatabaseWithKey(tempPath, key)
	if err != nil {
		_ = source.Close()
		return fmt.Errorf("create encrypted annual audit database: %w", err)
	}
	if err := copyAuditEvents(source, target); err != nil {
		_ = source.Close()
		_ = target.Close()
		_ = os.Remove(tempPath)
		return fmt.Errorf("copy annual audit events: %w", err)
	}
	if _, err := target.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		_ = source.Close()
		_ = target.Close()
		_ = os.Remove(tempPath)
		return fmt.Errorf("checkpoint encrypted annual audit database: %w", err)
	}
	if err := source.Close(); err != nil {
		_ = target.Close()
		_ = os.Remove(tempPath)
		return fmt.Errorf("close plaintext annual audit database: %w", err)
	}
	if err := target.Close(); err != nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("close encrypted annual audit database: %w", err)
	}
	if err := os.Chmod(tempPath, 0600); err != nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("restrict encrypted annual audit database permissions: %w", err)
	}
	legacyPath := path + ".plaintext-migrated"
	if _, err := os.Lstat(legacyPath); err == nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("legacy audit migration file already exists: %s", legacyPath)
	} else if !os.IsNotExist(err) {
		_ = os.Remove(tempPath)
		return fmt.Errorf("inspect legacy audit migration file: %w", err)
	}
	var staged []string
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		from := path + suffix
		if _, err := os.Lstat(from); os.IsNotExist(err) {
			continue
		} else if err != nil {
			_ = os.Remove(tempPath)
			return fmt.Errorf("inspect plaintext annual audit database files: %w", err)
		}
		if err := os.Rename(from, legacyPath+suffix); err != nil {
			for _, moved := range staged {
				_ = os.Rename(legacyPath+moved, path+moved)
			}
			_ = os.Remove(tempPath)
			return fmt.Errorf("stage plaintext annual audit database: %w", err)
		}
		staged = append(staged, suffix)
	}
	if err := os.Rename(tempPath, path); err != nil {
		for _, suffix := range staged {
			_ = os.Rename(legacyPath+suffix, path+suffix)
		}
		_ = os.Remove(tempPath)
		return fmt.Errorf("install encrypted annual audit database: %w", err)
	}
	for _, suffix := range staged {
		if err := os.Remove(legacyPath + suffix); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove migrated plaintext audit database: %w", err)
		}
	}
	return nil
}

func copyAuditEvents(source, target *sql.DB) error {
	rows, err := source.Query(`
		SELECT id, created_at, action, outcome, actor, client_ip, source, resource, detail
		FROM audit_events ORDER BY created_at, id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	tx, err := target.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for rows.Next() {
		var id, createdAt int64
		var action, outcome, actor, clientIP, sourceName, resource, detail string
		if err := rows.Scan(&id, &createdAt, &action, &outcome, &actor, &clientIP, &sourceName, &resource, &detail); err != nil {
			return err
		}
		if _, err := tx.Exec(`
			INSERT OR IGNORE INTO audit_events(id, created_at, action, outcome, actor, client_ip, source, resource, detail)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, createdAt, action, outcome, actor, clientIP, sourceName, resource, detail,
		); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return tx.Commit()
}

func openPlaintextAuditDatabase(path string, readOnly bool) (*sql.DB, error) {
	u := &url.URL{Scheme: "file", Path: path}
	query := u.Query()
	if readOnly {
		query.Set("mode", "ro")
		query.Set("_query_only", "1")
	}
	query.Set("_busy_timeout", "5000")
	query.Set("_foreign_keys", "1")
	u.RawQuery = query.Encode()
	db, err := sql.Open("sqlite3", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func openAuditDatabaseReadOnly(path, password string) (*sql.DB, error) {
	keyContents, err := os.ReadFile(path + ".key")
	if err != nil {
		return nil, fmt.Errorf("read audit database key: %w", err)
	}
	key, err := decryptKeyFile(keyContents, password)
	if err != nil {
		return nil, fmt.Errorf("decrypt audit database key: %w", err)
	}
	u := &url.URL{Scheme: "file", Path: path}
	query := u.Query()
	query.Set("mode", "ro")
	query.Set("_query_only", "1")
	query.Set("_busy_timeout", "5000")
	query.Set("_foreign_keys", "1")
	query.Set("_crypto_key", hex.EncodeToString(key))
	u.RawQuery = query.Encode()
	db, err := sql.Open("sqlite3", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func (s *auditStore) sealOlderDatabases(currentYear int) error {
	years, err := s.availableYearsLocked()
	if err != nil {
		return err
	}
	for _, year := range years {
		if year == currentYear {
			continue
		}
		path := annualAuditPath(s.basePath, year)
		if err := os.Chmod(path, 0400); err != nil {
			return fmt.Errorf("make archived audit database %d read-only: %w", year, err)
		}
		db, err := openAuditDatabaseReadOnly(path, s.password)
		if err == nil {
			if err := db.Close(); err != nil {
				return fmt.Errorf("close archived audit database %d: %w", year, err)
			}
			continue
		}
		if err := os.Chmod(path, 0600); err != nil {
			return fmt.Errorf("prepare archived audit database %d for recovery: %w", year, err)
		}
		db, err = openAuditDatabase(path, s.password)
		if err != nil {
			return fmt.Errorf("open archived audit database %d for recovery: %w", year, err)
		}
		if _, err := db.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
			_ = db.Close()
			return fmt.Errorf("checkpoint archived audit database %d: %w", year, err)
		}
		if err := db.Close(); err != nil {
			return fmt.Errorf("close archived audit database %d: %w", year, err)
		}
		if err := os.Chmod(path, 0400); err != nil {
			return fmt.Errorf("make archived audit database %d read-only: %w", year, err)
		}
	}
	return nil
}

func (s *auditStore) availableYearsLocked() ([]int, error) {
	extension := filepath.Ext(s.basePath)
	name := strings.TrimSuffix(filepath.Base(s.basePath), extension)
	entries, err := os.ReadDir(filepath.Dir(s.basePath))
	if err != nil {
		return nil, fmt.Errorf("list audit databases: %w", err)
	}
	prefix := name + "-"
	suffix := extension
	years := make(map[int]struct{})
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		filename := entry.Name()
		if !strings.HasPrefix(filename, prefix) || !strings.HasSuffix(filename, suffix) {
			continue
		}
		yearText := strings.TrimSuffix(strings.TrimPrefix(filename, prefix), suffix)
		if len(yearText) != 4 {
			continue
		}
		year, err := strconv.Atoi(yearText)
		if err == nil {
			years[year] = struct{}{}
		}
	}
	years[time.Now().UTC().Year()] = struct{}{}
	result := make([]int, 0, len(years))
	for year := range years {
		result = append(result, year)
	}
	sort.Ints(result)
	return result, nil
}

func (s *auditStore) AvailableYears() ([]int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.availableYearsLocked()
}

func (s *auditStore) withYear(year int, fn func(*sql.DB) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	currentYear := time.Now().UTC().Year()
	if year == currentYear {
		if s.activeYear != currentYear {
			if err := s.rotateLocked(currentYear); err != nil {
				return err
			}
		}
		return fn(s.activeDB)
	}
	path := annualAuditPath(s.basePath, year)
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return fmt.Errorf("audit database for %d does not exist", year)
	} else if err != nil {
		return fmt.Errorf("inspect audit database for %d: %w", year, err)
	}
	db, err := openAuditDatabaseReadOnly(path, s.password)
	if err != nil {
		return fmt.Errorf("open read-only audit database for %d: %w", year, err)
	}
	queryErr := fn(db)
	closeErr := db.Close()
	if queryErr != nil {
		return queryErr
	}
	if closeErr != nil {
		return fmt.Errorf("close read-only audit database for %d: %w", year, closeErr)
	}
	return nil
}

func (s *auditStore) rotateLocked(year int) error {
	if s.activeDB != nil {
		if _, err := s.activeDB.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
			return fmt.Errorf("checkpoint audit database for %d: %w", s.activeYear, err)
		}
		if err := s.activeDB.Close(); err != nil {
			return fmt.Errorf("close audit database for %d: %w", s.activeYear, err)
		}
		if err := os.Chmod(annualAuditPath(s.basePath, s.activeYear), 0400); err != nil {
			return fmt.Errorf("make audit database for %d read-only: %w", s.activeYear, err)
		}
	}
	path := annualAuditPath(s.basePath, year)
	if err := os.Chmod(path, 0600); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("prepare audit database for %d: %w", year, err)
	}
	db, err := openAuditDatabase(path, s.password)
	if err != nil {
		return fmt.Errorf("open audit database for %d: %w", year, err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = db.Close()
		return fmt.Errorf("restrict audit database permissions: %w", err)
	}
	s.activeDB = db
	s.activeYear = year
	key, err := loadAuditDatabaseKey(path, s.password)
	if err != nil {
		_ = db.Close()
		return err
	}
	chain, err := prepareAuditDatabaseIntegrity(db, key)
	if err != nil {
		_ = db.Close()
		return err
	}
	s.integrityKey = deriveAuditIntegrityKey(key)
	s.chainSequence = chain.Sequence
	s.chainHash = chain.Hash
	return nil
}

func (s *auditStore) Record(createdAt int64, action, outcome, actor, clientIP, source, resource, detail string) error {
	return s.recordForRequest(nil, createdAt, action, outcome, actor, clientIP, source, resource, detail)
}

func (s *auditStore) recordForRequest(r *http.Request, createdAt int64, action, outcome, actor, clientIP, source, resource, detail string) error {
	request := &auditWriteRequest{
		createdAt: createdAt,
		action:    action,
		outcome:   outcome,
		actor:     actor,
		clientIP:  clientIP,
		source:    source,
		resource:  resource,
		detail:    detail,
		queuedAt:  time.Now(),
		result:    make(chan auditWriteResult, 1),
	}
	s.submitMu.RLock()
	if s.closed {
		s.submitMu.RUnlock()
		return fmt.Errorf("audit store is closed")
	}
	s.writeQueue <- request
	s.submitMu.RUnlock()

	result := <-request.result
	recordDBOperationMetrics(r, result.queueWait, 0, "audit_queue_wait")
	if result.rotationTime > 0 {
		recordDBOperationMetrics(r, result.rotationTime, 0, "audit_store_rotation")
	}
	recordDBOperationMetrics(r, result.writeTime, result.queryCount, "audit_batch_write")
	return result.err
}

func (s *auditStore) runAuditWriter() {
	defer close(s.writerDone)
	for first := range s.writeQueue {
		batch := []*auditWriteRequest{first}
		timer := time.NewTimer(auditBatchWindow)
		collecting := true
		for collecting && len(batch) < auditBatchMaxEvents {
			select {
			case request, ok := <-s.writeQueue:
				if !ok {
					collecting = false
					continue
				}
				batch = append(batch, request)
			case <-timer.C:
				collecting = false
			}
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		s.writeAuditBatch(batch)
	}
}

func (s *auditStore) writeAuditBatch(batch []*auditWriteRequest) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for start := 0; start < len(batch); {
		year := time.Unix(batch[start].createdAt, 0).UTC().Year()
		end := start + 1
		for end < len(batch) && time.Unix(batch[end].createdAt, 0).UTC().Year() == year {
			end++
		}

		group := batch[start:end]
		writeStarted := time.Now()
		rotationTime := time.Duration(0)
		var err error
		if s.activeDB == nil || s.activeYear != year {
			rotationStarted := time.Now()
			err = s.rotateLocked(year)
			rotationTime = time.Since(rotationStarted)
		}

		transactionTime := time.Duration(0)
		queryCounts := make([]int, len(group))
		if err == nil {
			transactionStarted := time.Now()
			queryCounts, err = s.insertAuditEvents(group)
			transactionTime = time.Since(transactionStarted)
		}

		for index, request := range group {
			request.result <- auditWriteResult{
				err:          err,
				queueWait:    writeStarted.Sub(request.queuedAt),
				rotationTime: rotationTime,
				writeTime:    transactionTime,
				queryCount:   queryCounts[index],
			}
		}
		start = end
	}
}

func (s *auditStore) insertAuditEvents(batch []*auditWriteRequest) ([]int, error) {
	queryCounts := make([]int, len(batch))
	nextSequence := s.chainSequence
	nextHash := s.chainHash
	tx, err := s.activeDB.Begin()
	if err != nil {
		return queryCounts, fmt.Errorf("begin audit batch transaction: %w", err)
	}
	defer tx.Rollback()

	statement, err := tx.Prepare(auditInsertSQL)
	if err != nil {
		return queryCounts, fmt.Errorf("prepare audit batch insert: %w", err)
	}
	statementOpen := true
	defer func() {
		if statementOpen {
			_ = statement.Close()
		}
	}()

	for index, request := range batch {
		queryCounts[index] = 1
		record := auditChainRecord{
			Sequence:  nextSequence + 1,
			CreatedAt: request.createdAt,
			Action:    request.action,
			Outcome:   request.outcome,
			Actor:     request.actor,
			ClientIP:  request.clientIP,
			Source:    request.source,
			Resource:  request.resource,
			Detail:    request.detail,
			Previous:  nextHash,
		}
		recordHash := auditRecordHash(s.integrityKey, record)
		if _, err := statement.Exec(
			request.createdAt,
			request.action,
			request.outcome,
			request.actor,
			request.clientIP,
			request.source,
			request.resource,
			request.detail,
			record.Sequence,
			record.Previous,
			recordHash,
		); err != nil {
			return queryCounts, fmt.Errorf("insert audit event: %w", err)
		}
		nextSequence = record.Sequence
		nextHash = recordHash
	}
	if err := statement.Close(); err != nil {
		statementOpen = false
		return queryCounts, fmt.Errorf("close audit batch insert: %w", err)
	}
	statementOpen = false
	result, err := tx.Exec(`
		UPDATE audit_chain_state
		SET last_sequence = ?, last_hash = ?
		WHERE id = 1 AND version = ?`,
		nextSequence, nextHash, auditChainVersion,
	)
	if err != nil {
		return queryCounts, fmt.Errorf("update audit chain state: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return queryCounts, fmt.Errorf("check audit chain state: %w", err)
	}
	if affected != 1 {
		return queryCounts, fmt.Errorf("audit chain state update affected %d rows", affected)
	}
	if err := tx.Commit(); err != nil {
		return queryCounts, fmt.Errorf("commit audit batch: %w", err)
	}
	s.chainSequence = nextSequence
	s.chainHash = nextHash
	return queryCounts, nil
}

func (s *auditStore) VerifyYear(year int) (auditIntegrityResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	path := annualAuditPath(s.basePath, year)
	var db *sql.DB
	if year == s.activeYear && s.activeDB != nil {
		db = s.activeDB
	} else {
		var err error
		db, err = openAuditDatabaseReadOnly(path, s.password)
		if err != nil {
			return auditIntegrityResult{}, fmt.Errorf("open audit database for %d: %w", year, err)
		}
		defer db.Close()
	}
	key, err := loadAuditDatabaseKey(path, s.password)
	if err != nil {
		return auditIntegrityResult{}, err
	}
	return verifyAuditDatabase(db, deriveAuditIntegrityKey(key), year), nil
}

func (s *auditStore) Close() error {
	s.closeOnce.Do(func() {
		s.submitMu.Lock()
		s.closed = true
		close(s.writeQueue)
		s.submitMu.Unlock()

		<-s.writerDone
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.activeDB == nil {
			return
		}
		if _, err := s.activeDB.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
			_ = s.activeDB.Close()
			s.activeDB = nil
			s.closeErr = fmt.Errorf("checkpoint active audit database: %w", err)
			return
		}
		if err := s.activeDB.Close(); err != nil {
			s.activeDB = nil
			s.closeErr = fmt.Errorf("close active audit database: %w", err)
			return
		}
		s.activeDB = nil
		if err := os.Chmod(annualAuditPath(s.basePath, s.activeYear), 0400); err != nil {
			s.closeErr = fmt.Errorf("make stopped audit database read-only: %w", err)
		}
	})
	return s.closeErr
}
