package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func BenchmarkBrowseSecrets16000(b *testing.B) {
	db, err := sql.Open("sqlite3", filepath.Join(b.TempDir(), "secrets.db")+"?_crypto_key=benchmark-only-key&_journal_mode=WAL")
	if err != nil {
		b.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	defer db.Close()
	if err := initializeSecretsDatabase(db); err != nil {
		b.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		b.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`
		WITH RECURSIVE items(n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM items WHERE n < 15999)
		INSERT INTO secrets(path, current_version, created_at, updated_at)
		SELECT printf('kv/group-%02d/secret-%05d', n % 16, n), 1, 1, 1 FROM items;
	`); err != nil {
		b.Fatal(err)
	}
	if _, err := tx.Exec(`
		INSERT INTO secret_versions(path, version, data, created_at)
		SELECT path, 1, ?, 1 FROM secrets`, strings.Repeat("x", 4096)); err != nil {
		b.Fatal(err)
	}
	for group := 0; group < 16; group++ {
		if _, err := tx.Exec(
			"INSERT INTO secret_listing(parent_path, child_key, ref_count) VALUES ('kv', ?, 1000)",
			fmt.Sprintf("group-%02d/", group),
		); err != nil {
			b.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		b.Fatal(err)
	}
	s := &server{
		secretsDB: db,
		sessions: map[string]sessionInfo{
			"session": {role: "admin", expiresAt: time.Now().Add(time.Hour)},
		},
	}
	for _, test := range []struct {
		query string
		total int
		first string
	}{
		{"all=true&limit=20", 16000, "group-00/secret-00000"},
		{"all=true&limit=20&offset=15000", 16000, "group-15/secret-00015"},
		{"group=group-08&limit=20", 1000, "group-08/secret-00008"},
		{"all=true&q=SECRET-15&limit=20", 1000, "group-00/secret-15008"},
	} {
		b.Run(test.query, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				request := httptest.NewRequest(http.MethodGet, "/v1/secrets-browser?"+test.query, nil)
				request.AddCookie(&http.Cookie{Name: "vault_session", Value: "session"})
				response := httptest.NewRecorder()
				s.browseSecrets(response, request)
				if response.Code != http.StatusOK {
					b.Fatalf("browse status = %d", response.Code)
				}
				var page struct {
					Paths []string `json:"paths"`
					Total int      `json:"total"`
				}
				if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
					b.Fatal(err)
				}
				if page.Total != test.total || len(page.Paths) != 20 || page.Paths[0] != test.first {
					b.Fatalf("unexpected page: total=%d paths=%v", page.Total, page.Paths)
				}
			}
		})
	}
}

type benchmarkDriver struct {
	name   string
	driver string
	dsn    func(string) string
}

func BenchmarkDatabaseDrivers(b *testing.B) {
	drivers := []benchmarkDriver{
		{
			name:   "CovenantSQL-Encrypted",
			driver: "sqlite3",
			dsn: func(path string) string {
				return path + "?_crypto_key=benchmark-only-key&_journal_mode=WAL&_busy_timeout=5000&_foreign_keys=1"
			},
		},
		{
			name:   "CovenantSQL-Plaintext",
			driver: "sqlite3",
			dsn: func(path string) string {
				return path + "?_journal_mode=WAL&_busy_timeout=5000&_foreign_keys=1"
			},
		},
	}

	for _, driver := range drivers {
		b.Run(driver.name, func(b *testing.B) {
			db := openBenchmarkDatabase(b, driver)
			b.Run("AuditInsert", func(b *testing.B) {
				benchmarkAuditInsert(b, db)
			})
			b.Run("SecretWriteRead", func(b *testing.B) {
				benchmarkSecretWriteRead(b, db)
			})
		})
	}
}

func openBenchmarkDatabase(b *testing.B, driver benchmarkDriver) *sql.DB {
	b.Helper()
	db, err := sql.Open(driver.driver, driver.dsn(filepath.Join(b.TempDir(), "benchmark.db")))
	if err != nil {
		b.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	b.Cleanup(func() {
		if err := db.Close(); err != nil {
			b.Errorf("close benchmark database: %v", err)
		}
	})
	if err := db.Ping(); err != nil {
		b.Fatalf("open %s database: %v", driver.name, err)
	}
	if _, err := db.Exec(`
		CREATE TABLE audit_events (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			created_at INTEGER NOT NULL,
			action TEXT NOT NULL,
			outcome TEXT NOT NULL,
			actor TEXT NOT NULL,
			client_ip TEXT NOT NULL,
			source TEXT NOT NULL,
			resource TEXT NOT NULL,
			detail TEXT NOT NULL
		);
		CREATE INDEX audit_events_created_at ON audit_events(created_at DESC);
		CREATE TABLE secrets (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			path TEXT NOT NULL UNIQUE,
			value TEXT NOT NULL
		);
	`); err != nil {
		b.Fatal(err)
	}
	return db
}

func benchmarkAuditInsert(b *testing.B, db *sql.DB) {
	statement, err := db.Prepare(`INSERT INTO audit_events(
		created_at, action, outcome, actor, client_ip, source, resource, detail
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		b.Fatal(err)
	}
	defer statement.Close()

	if _, err := statement.Exec(int64(1), "server_backup", "success", "admin", "127.0.0.1", "web", "server-backup", ""); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := statement.Exec(
			int64(i+2), "secret_write", "success", "admin", "127.0.0.1", "web", "api/v1/kv/data/app/database", "",
		); err != nil {
			b.Fatal(err)
		}
	}
}

func benchmarkSecretWriteRead(b *testing.B, db *sql.DB) {
	write, err := db.Prepare(`
		INSERT INTO secrets(path, value) VALUES (?, ?)
		ON CONFLICT(path) DO UPDATE SET value = excluded.value`)
	if err != nil {
		b.Fatal(err)
	}
	defer write.Close()
	read, err := db.Prepare("SELECT value FROM secrets WHERE path = ?")
	if err != nil {
		b.Fatal(err)
	}
	defer read.Close()

	path := "app/database"
	if _, err := write.Exec(path, `{"DATABASE_HOST":"db.example","DATABASE_PORT":"5432"}`); err != nil {
		b.Fatal(err)
	}
	var value string
	if err := read.QueryRow(path).Scan(&value); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		payload := fmt.Sprintf(`{"version":%d,"value":"secret-%d"}`, i+1, i)
		if _, err := write.Exec(path, payload); err != nil {
			b.Fatal(err)
		}
		var got string
		if err := read.QueryRow(path).Scan(&got); err != nil {
			b.Fatal(err)
		}
		if got != payload {
			b.Fatalf("secret value = %q, want %q", got, payload)
		}
	}
}
