package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"
)

func (s *server) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	checks := []func(context.Context) error{
		func(ctx context.Context) error {
			_, err := measureDBQueryNamed(r, "health_check", func() (struct{}, error) {
				return struct{}{}, checkDatabaseHealth(ctx, s.db)
			})
			return err
		},
		func(ctx context.Context) error {
			_, err := measureDBQueryNamed(r, "health_check", func() (struct{}, error) {
				return struct{}{}, checkDatabaseHealth(ctx, s.secretsDB)
			})
			return err
		},
		func(ctx context.Context) error {
			if s.auditStore == nil {
				return nil
			}
			_, err := measureDBQueryNamed(r, "health_check", func() (struct{}, error) {
				partition := auditPartition(s.auditStore.period, time.Now().UTC())
				return struct{}{}, s.auditStore.withPartition(partition, func(db *sql.DB) error {
					return checkDatabaseHealth(ctx, db)
				})
			})
			return err
		},
	}
	if s.operatorDB != nil {
		checks = append(checks, func(ctx context.Context) error {
			_, err := measureDBQueryNamed(r, "health_check", func() (struct{}, error) {
				return struct{}{}, checkDatabaseHealth(ctx, s.operatorDB)
			})
			return err
		})
	}
	results := make(chan error, len(checks))
	for _, check := range checks {
		go func(check func(context.Context) error) {
			results <- check(ctx)
		}(check)
	}
	healthy := true
	for range checks {
		if err := <-results; err != nil {
			healthy = false
		}
	}
	if !healthy {
		writeJSON(w, http.StatusServiceUnavailable, map[string]bool{"ok": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) liveness(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func checkDatabaseHealth(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errors.New("database unavailable")
	}
	var result int
	if err := db.QueryRowContext(ctx, "SELECT 1").Scan(&result); err != nil {
		return err
	}
	if result != 1 {
		return errors.New("database health query returned an unexpected result")
	}
	return nil
}
