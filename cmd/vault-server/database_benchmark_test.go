package main

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
)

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
