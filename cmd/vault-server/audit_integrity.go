package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const auditChainVersion = 1

type auditChainState struct {
	Sequence int64
	Hash     string
}

type auditIntegrityResult struct {
	Year             int    `json:"year"`
	Partition        string `json:"partition,omitempty"`
	Valid            bool   `json:"valid"`
	RecordCount      int64  `json:"record_count"`
	FirstSequence    int64  `json:"first_sequence,omitempty"`
	LastSequence     int64  `json:"last_sequence,omitempty"`
	FirstHash        string `json:"first_hash,omitempty"`
	LastHash         string `json:"last_hash,omitempty"`
	FailureSequence  int64  `json:"failure_sequence,omitempty"`
	Failure          string `json:"failure,omitempty"`
	IntegrityVersion int    `json:"integrity_version"`
}

type auditChainRecord struct {
	Sequence  int64
	CreatedAt int64
	Action    string
	Outcome   string
	Actor     string
	ClientIP  string
	Source    string
	Resource  string
	Detail    string
	Previous  string
}

func deriveAuditIntegrityKey(databaseKey []byte) []byte {
	mac := hmac.New(sha256.New, databaseKey)
	_, _ = mac.Write([]byte("vault-server-audit-integrity-v1"))
	return mac.Sum(nil)
}

func auditRecordHash(key []byte, record auditChainRecord) string {
	encoded, err := json.Marshal([]any{
		auditChainVersion,
		record.Sequence,
		record.CreatedAt,
		record.Action,
		record.Outcome,
		record.Actor,
		record.ClientIP,
		record.Source,
		record.Resource,
		record.Detail,
		record.Previous,
	})
	if err != nil {
		panic(fmt.Sprintf("marshal audit chain record: %v", err))
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(encoded)
	return hex.EncodeToString(mac.Sum(nil))
}

func ensureAuditIntegrityColumns(db *sql.DB) error {
	rows, err := db.Query("PRAGMA table_info(audit_events)")
	if err != nil {
		return fmt.Errorf("inspect audit event schema: %w", err)
	}
	columns := make(map[string]bool)
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read audit event schema: %w", err)
		}
		columns[name] = true
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close audit event schema: %w", err)
	}
	for _, definition := range []struct {
		name string
		ddl  string
	}{
		{"event_sequence", "ALTER TABLE audit_events ADD COLUMN event_sequence INTEGER"},
		{"previous_hash", "ALTER TABLE audit_events ADD COLUMN previous_hash TEXT"},
		{"record_hash", "ALTER TABLE audit_events ADD COLUMN record_hash TEXT"},
	} {
		if !columns[definition.name] {
			if _, err := db.Exec(definition.ddl); err != nil {
				return fmt.Errorf("add audit %s column: %w", definition.name, err)
			}
		}
	}
	return nil
}

func prepareAuditDatabaseIntegrity(db *sql.DB, databaseKey []byte, verify bool) (auditChainState, error) {
	if err := ensureAuditIntegrityColumns(db); err != nil {
		return auditChainState{}, err
	}
	key := deriveAuditIntegrityKey(databaseKey)
	if _, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS audit_chain_state (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			version INTEGER NOT NULL,
			last_sequence INTEGER NOT NULL,
			last_hash TEXT NOT NULL
		)`); err != nil {
		return auditChainState{}, fmt.Errorf("create audit chain state: %w", err)
	}

	var state auditChainState
	err := db.QueryRow("SELECT last_sequence, last_hash FROM audit_chain_state WHERE id = 1").
		Scan(&state.Sequence, &state.Hash)
	if err == nil {
		if verify {
			result := verifyAuditDatabase(db, key, 0)
			if !result.Valid {
				return auditChainState{}, fmt.Errorf("audit chain verification failed at sequence %d: %s", result.FailureSequence, result.Failure)
			}
		}
		return state, nil
	}
	if err != sql.ErrNoRows {
		return auditChainState{}, fmt.Errorf("read audit chain state: %w", err)
	}

	tx, err := db.Begin()
	if err != nil {
		return auditChainState{}, fmt.Errorf("begin audit chain migration: %w", err)
	}
	defer tx.Rollback()
	rows, err := tx.Query(`
		SELECT id, created_at, action, outcome, actor, client_ip, source, resource, detail,
		       event_sequence, previous_hash, record_hash
		FROM audit_events ORDER BY created_at, id`)
	if err != nil {
		return auditChainState{}, fmt.Errorf("read audit events for chain migration: %w", err)
	}
	records := make([]auditChainRecord, 0)
	ids := make([]int64, 0)
	for rows.Next() {
		var id int64
		var sequence sql.NullInt64
		var previous, recordHash sql.NullString
		var record auditChainRecord
		if err := rows.Scan(
			&id,
			&record.CreatedAt,
			&record.Action,
			&record.Outcome,
			&record.Actor,
			&record.ClientIP,
			&record.Source,
			&record.Resource,
			&record.Detail,
			&sequence,
			&previous,
			&recordHash,
		); err != nil {
			_ = rows.Close()
			return auditChainState{}, fmt.Errorf("scan audit event for chain migration: %w", err)
		}
		if sequence.Valid || previous.Valid || recordHash.Valid {
			_ = rows.Close()
			return auditChainState{}, fmt.Errorf("audit chain state is missing but event %d is already partially chained", id)
		}
		ids = append(ids, id)
		records = append(records, record)
	}
	if err := rows.Close(); err != nil {
		return auditChainState{}, fmt.Errorf("close audit events for chain migration: %w", err)
	}

	previousHash := ""
	for index := range records {
		records[index].Sequence = int64(index + 1)
		records[index].Previous = previousHash
		previousHash = auditRecordHash(key, records[index])
		if _, err := tx.Exec(`
			UPDATE audit_events
			SET event_sequence = ?, previous_hash = ?, record_hash = ?
			WHERE id = ?`,
			records[index].Sequence, records[index].Previous, previousHash, ids[index],
		); err != nil {
			return auditChainState{}, fmt.Errorf("chain migrated audit event %d: %w", ids[index], err)
		}
	}
	state = auditChainState{Sequence: int64(len(records)), Hash: previousHash}
	if _, err := tx.Exec(`
		INSERT INTO audit_chain_state(id, version, last_sequence, last_hash)
		VALUES (1, ?, ?, ?)`,
		auditChainVersion, state.Sequence, state.Hash,
	); err != nil {
		return auditChainState{}, fmt.Errorf("initialize audit chain state: %w", err)
	}
	if _, err := tx.Exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_events_event_sequence ON audit_events(event_sequence)"); err != nil {
		return auditChainState{}, fmt.Errorf("index audit event sequence: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return auditChainState{}, fmt.Errorf("commit audit chain migration: %w", err)
	}
	return state, nil
}

func loadAuditDatabaseKey(path, password string) ([]byte, error) {
	contents, err := os.ReadFile(path + ".key")
	if err != nil {
		return nil, fmt.Errorf("read audit database key: %w", err)
	}
	key, err := decryptKeyFile(contents, password)
	if err != nil {
		return nil, fmt.Errorf("decrypt audit database key: %w", err)
	}
	return key, nil
}

func prepareAuditIntegrity(basePath, password, activePath string) error {
	entries, err := os.ReadDir(filepath.Dir(basePath))
	if err != nil {
		return fmt.Errorf("list annual audit databases: %w", err)
	}
	extension := filepath.Ext(basePath)
	prefix := strings.TrimSuffix(filepath.Base(basePath), extension) + "-"
	paths := make([]string, 0)
	for _, entry := range entries {
		if entry.IsDir() ||
			!strings.HasPrefix(entry.Name(), prefix) ||
			!strings.HasSuffix(entry.Name(), extension) {
			continue
		}
		paths = append(paths, filepath.Join(filepath.Dir(basePath), entry.Name()))
	}
	for _, path := range paths {
		if filepath.Clean(path) == filepath.Clean(activePath) {
			// The active database is verified once after it is opened by the
			// audit store. Avoid scanning a potentially large database twice.
			continue
		}
		log.Printf("Preparing archived audit database %s", filepath.Base(path))
		started := time.Now()
		if err := os.Chmod(path, 0600); err != nil {
			return fmt.Errorf("prepare audit database %s for integrity migration: %w", path, err)
		}
		key, err := loadAuditDatabaseKey(path, password)
		if err != nil {
			return err
		}
		db, err := openAuditDatabase(path, password)
		if err != nil {
			return fmt.Errorf("open audit database for integrity migration: %w", err)
		}
		_, prepareErr := prepareAuditDatabaseIntegrity(db, key, false)
		closeErr := db.Close()
		if prepareErr != nil {
			return prepareErr
		}
		if closeErr != nil {
			return fmt.Errorf("close audit integrity migration: %w", closeErr)
		}
		log.Printf(
			"Archived audit database %s prepared in %s",
			filepath.Base(path),
			time.Since(started),
		)
	}
	return nil
}

func verifyAuditDatabase(db *sql.DB, integrityKey []byte, year int) auditIntegrityResult {
	result := auditIntegrityResult{Year: year, Valid: false, IntegrityVersion: auditChainVersion}
	rows, err := db.Query(`
		SELECT event_sequence, created_at, action, outcome, actor, client_ip, source, resource,
		       detail, previous_hash, record_hash
		FROM audit_events
		ORDER BY event_sequence`)
	if err != nil {
		result.Failure = "could not read chained audit records"
		return result
	}
	defer rows.Close()
	previousHash := ""
	for rows.Next() {
		var record auditChainRecord
		var recordHash string
		if err := rows.Scan(
			&record.Sequence,
			&record.CreatedAt,
			&record.Action,
			&record.Outcome,
			&record.Actor,
			&record.ClientIP,
			&record.Source,
			&record.Resource,
			&record.Detail,
			&record.Previous,
			&recordHash,
		); err != nil {
			result.Failure = "invalid chained audit record"
			result.FailureSequence = result.LastSequence + 1
			return result
		}
		result.RecordCount++
		if result.RecordCount == 1 {
			result.FirstSequence = record.Sequence
			result.FirstHash = recordHash
		}
		result.LastSequence = record.Sequence
		result.LastHash = recordHash
		expectedSequence := result.RecordCount
		if record.Sequence != expectedSequence {
			result.Failure = "audit event sequence is not contiguous"
			result.FailureSequence = expectedSequence
			return result
		}
		if !hmac.Equal([]byte(record.Previous), []byte(previousHash)) {
			result.Failure = "audit event previous hash does not match"
			result.FailureSequence = record.Sequence
			return result
		}
		expectedHash := auditRecordHash(integrityKey, record)
		if !hmac.Equal([]byte(recordHash), []byte(expectedHash)) {
			result.Failure = "audit event record hash does not match"
			result.FailureSequence = record.Sequence
			return result
		}
		previousHash = recordHash
	}
	if err := rows.Err(); err != nil {
		result.Failure = "could not iterate chained audit records"
		return result
	}
	var version int
	var stateSequence int64
	var stateHash string
	err = db.QueryRow(`
		SELECT version, last_sequence, last_hash
		FROM audit_chain_state WHERE id = 1`,
	).Scan(&version, &stateSequence, &stateHash)
	if err != nil {
		result.Failure = "audit chain state is missing"
		return result
	}
	if version != auditChainVersion || stateSequence != result.RecordCount || stateHash != previousHash {
		result.Failure = "audit chain state does not match records"
		result.FailureSequence = result.RecordCount
		return result
	}
	result.Valid = true
	return result
}
