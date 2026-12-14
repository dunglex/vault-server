package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"vault-server/internal/secretbrowser"
)

type secretRequest struct {
	Data    map[string]any `json:"data"`
	Options struct {
		CAS *int64 `json:"cas"`
	} `json:"options"`
}

func (s *server) getKVSecret(w http.ResponseWriter, r *http.Request) {
	source, mount, path := "api", r.PathValue("mount"), r.PathValue("path")
	if !validSecretMount(mount) || !validSecretPath(mount+"/"+path) {
		s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, path, "invalid_secret_path")
		writeInvalidSecretPath(w)
		return
	}
	access, ok := s.apiSecretAccessForRequest(w, r)
	if !ok {
		s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, path, "unauthorized")
		return
	}
	allowed, err := s.secretMountAllowedForRequest(r, access, mount)
	if err != nil {
		s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, path, "scope_lookup_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify secret access"})
		return
	}
	if !allowed {
		s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, secretStoragePath(mount, path), "scope_denied")
		denySecretScope(w)
		return
	}
	path = secretStoragePath(mount, path)
	var requestedVersion *int64
	if versionValue := r.URL.Query().Get("version"); versionValue != "" {
		version, err := strconv.ParseInt(versionValue, 10, 64)
		if err != nil || version < 1 {
			s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, path, "invalid_version")
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "version must be a positive integer"})
			return
		}
		requestedVersion = &version
	}
	versionRecord, err := measureDBQuery(r, func() (secretVersionRecord, error) {
		return s.readSecretVersion(path, requestedVersion)
	})
	if err != nil {
		version := versionRecord.Version
		if version == 0 && requestedVersion != nil {
			version = *requestedVersion
		}
		if err == sql.ErrNoRows || errors.Is(err, errSecretDeleted) || errors.Is(err, errSecretDestroyed) {
			s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, path, auditVersionDetail("not_found", version))
			writeJSON(w, http.StatusNotFound, map[string]any{"errors": []string{"secret not found"}})
		} else {
			s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, path, auditVersionDetail("storage_error", version))
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read secret"})
		}
		return
	}
	plaintext, err := s.decryptSecret(versionRecord.Data.String)
	if err != nil {
		s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, path, auditVersionDetail("storage_error", versionRecord.Version))
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "invalid stored secret"})
		return
	}
	var data map[string]any
	if err := json.Unmarshal(plaintext, &data); err != nil {
		s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, path, auditVersionDetail("storage_error", versionRecord.Version))
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "invalid stored secret"})
		return
	}
	s.recordAuditEvent(r, "read", "success", s.auditRequestActor(r, source), source, path, auditVersionDetail("", versionRecord.Version))
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"data": data,
		"metadata": map[string]any{
			"version":      versionRecord.Version,
			"created_time": time.Unix(versionRecord.CreatedAt, 0).UTC().Format(time.RFC3339),
			"destroyed":    versionRecord.DestroyedAt.Valid,
		},
	}})
}

func (s *server) putKVSecret(w http.ResponseWriter, r *http.Request) {
	source, mount, path := "api", r.PathValue("mount"), r.PathValue("path")
	if !validSecretMount(mount) || !validSecretPath(mount+"/"+path) {
		s.recordAuditEvent(r, "update", "failure", s.auditRequestActor(r, source), source, path, "invalid_secret_path")
		writeInvalidSecretPath(w)
		return
	}
	access, ok := s.apiSecretAccessForRequest(w, r)
	if !ok {
		s.recordAuditEvent(r, "update", "failure", s.auditRequestActor(r, source), source, path, "unauthorized")
		return
	}
	allowed, err := s.secretMountAllowedForRequest(r, access, mount)
	if err != nil {
		s.recordAuditEvent(r, "update", "failure", s.auditRequestActor(r, source), source, path, "scope_lookup_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify secret access"})
		return
	}
	if !allowed {
		s.recordAuditEvent(r, "update", "failure", s.auditRequestActor(r, source), source, secretStoragePath(mount, path), "scope_denied")
		denySecretScope(w)
		return
	}
	if !s.requireWritableAPIAccess(w, r, access, "update", path) {
		return
	}
	path = secretStoragePath(mount, path)
	action := "create"
	var currentVersion int64
	_, currentVersionErr := measureDBQuery(r, func() (struct{}, error) {
		return struct{}{}, s.secretsDB.QueryRow("SELECT current_version FROM secrets WHERE path = ?", path).Scan(&currentVersion)
	})
	if currentVersionErr == nil {
		action = "update"
	} else if currentVersionErr != sql.ErrNoRows {
		s.recordAuditEvent(r, action, "failure", s.auditRequestActor(r, source), source, path, "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not store secret"})
		return
	}
	var req secretRequest
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&req); err != nil || req.Data == nil {
		s.recordAuditEvent(r, action, "failure", s.auditRequestActor(r, source), source, path, "invalid_request")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid secret data"})
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		s.recordAuditEvent(r, action, "failure", s.auditRequestActor(r, source), source, path, "invalid_request")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid secret data"})
		return
	}
	if req.Options.CAS != nil && *req.Options.CAS < 0 {
		s.recordAuditEvent(r, action, "failure", s.auditRequestActor(r, source), source, path, "invalid_request")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "compare-and-set version must not be negative"})
		return
	}
	data := req.Data
	if r.Method == http.MethodPatch {
		versionRecord, err := s.readSecretVersion(path, nil)
		if err != nil {
			if err == sql.ErrNoRows || errors.Is(err, errSecretDeleted) || errors.Is(err, errSecretDestroyed) {
				s.recordAuditEvent(r, "update", "failure", s.auditRequestActor(r, source), source, path, "not_found")
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cannot patch a secret with no current version"})
				return
			}
			s.recordAuditEvent(r, "update", "failure", s.auditRequestActor(r, source), source, path, "storage_error")
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read current secret"})
			return
		}
		currentPlaintext, err := s.decryptSecret(versionRecord.Data.String)
		if err != nil {
			s.recordAuditEvent(r, "update", "failure", s.auditRequestActor(r, source), source, path, "storage_error")
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "invalid stored secret"})
			return
		}
		merged := make(map[string]any)
		if err := json.Unmarshal(currentPlaintext, &merged); err != nil {
			s.recordAuditEvent(r, "update", "failure", s.auditRequestActor(r, source), source, path, "storage_error")
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "invalid stored secret"})
			return
		}
		for key, value := range req.Data {
			merged[key] = value
		}
		data = merged
		if req.Options.CAS == nil {
			req.Options.CAS = &versionRecord.Version
		}
	}
	plaintext, err := json.Marshal(data)
	if err != nil {
		s.recordAuditEvent(r, action, "failure", s.auditRequestActor(r, source), source, path, "invalid_request")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid secret data"})
		return
	}
	encrypted, err := s.encryptSecret(plaintext)
	if err != nil {
		s.recordAuditEvent(r, action, "failure", s.auditRequestActor(r, source), source, path, "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not store secret"})
		return
	}
	version, created, err := s.writeSecretVersionForRequest(r, path, encrypted, plaintext, s.auditRequestActor(r, source), req.Options.CAS)
	if err != nil {
		if errors.Is(err, errSecretCASMismatch) {
			detail := "cas_mismatch"
			if req.Options.CAS != nil {
				detail += fmt.Sprintf(";expected_version=%d", *req.Options.CAS)
			}
			if currentVersion > 0 {
				detail += fmt.Sprintf(";current_version=%d", currentVersion)
			}
			s.recordAuditEvent(r, action, "failure", s.auditRequestActor(r, source), source, path, detail)
			writeJSON(w, http.StatusConflict, map[string]string{"error": "secret version changed; read the latest version and retry"})
			return
		}
		s.recordAuditEvent(r, action, "failure", s.auditRequestActor(r, source), source, path, "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not store secret"})
		return
	}
	if created {
		action = "create"
	}
	unchanged := !created && version == currentVersion
	detail := auditVersionDetail("", version)
	if unchanged {
		detail = "unchanged;" + detail
	}
	s.recordAuditEvent(r, action, "success", s.auditRequestActor(r, source), source, path, detail)
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"version": version}, "unchanged": unchanged})
}

func (s *server) deleteKVSecret(w http.ResponseWriter, r *http.Request) {
	source, mount, path := "api", r.PathValue("mount"), r.PathValue("path")
	if !validSecretMount(mount) || !validSecretPath(mount+"/"+path) {
		s.recordAuditEvent(r, "delete", "failure", s.auditRequestActor(r, source), source, path, "invalid_secret_path")
		writeInvalidSecretPath(w)
		return
	}
	access, ok := s.apiSecretAccessForRequest(w, r)
	if !ok {
		s.recordAuditEvent(r, "delete", "failure", s.auditRequestActor(r, source), source, path, "unauthorized")
		return
	}
	allowed, err := s.secretMountAllowedForRequest(r, access, mount)
	if err != nil {
		s.recordAuditEvent(r, "delete", "failure", s.auditRequestActor(r, source), source, path, "scope_lookup_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify secret access"})
		return
	}
	if !allowed {
		s.recordAuditEvent(r, "delete", "failure", s.auditRequestActor(r, source), source, secretStoragePath(mount, path), "scope_denied")
		denySecretScope(w)
		return
	}
	if !s.requireWritableAPIAccess(w, r, access, "delete", path) {
		return
	}
	path = secretStoragePath(mount, path)
	version, found, err := s.softDeleteCurrentSecretForRequest(r, path)
	if err != nil {
		s.recordAuditEvent(r, "delete", "failure", s.auditRequestActor(r, source), source, path, "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not delete secret"})
		return
	}
	detail := "no_current_version"
	if found {
		detail = auditVersionDetail("", version)
	}
	s.recordAuditEvent(r, "delete", "success", s.auditRequestActor(r, source), source, path, detail)
	writeJSON(w, http.StatusNoContent, nil)
}

func (s *server) listKVMetadata(w http.ResponseWriter, r *http.Request) {
	source, mount, path := "api", r.PathValue("mount"), r.PathValue("path")
	if !validSecretMount(mount) || (path != "" && !validSecretPath(path)) {
		s.recordAuditEvent(r, "list", "failure", s.auditRequestActor(r, source), source, path, "invalid_secret_path")
		writeInvalidSecretPath(w)
		return
	}
	access, ok := s.apiSecretAccessForRequest(w, r)
	if !ok {
		s.recordAuditEvent(r, "list", "failure", s.auditRequestActor(r, source), source, path, "unauthorized")
		return
	}
	allowed, err := s.secretMountAllowedForRequest(r, access, mount)
	if err != nil {
		s.recordAuditEvent(r, "list", "failure", s.auditRequestActor(r, source), source, path, "scope_lookup_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify secret access"})
		return
	}
	if !allowed {
		s.recordAuditEvent(r, "list", "failure", s.auditRequestActor(r, source), source, secretStoragePath(mount, path), "scope_denied")
		denySecretScope(w)
		return
	}
	prefix := ""
	if path != "" {
		prefix = path + "/"
	}
	storagePrefix := mount + "/" + prefix
	rows, err := trackDBRowsNamed(r, "metadata_listing", func() (*sql.Rows, error) {
		return s.secretsDB.Query(`
			SELECT child_key
			FROM secret_listing
			WHERE parent_path = ?
			ORDER BY child_key`, strings.TrimSuffix(storagePrefix, "/"))
	})
	if err != nil {
		s.recordAuditEvent(r, "list", "failure", s.auditRequestActor(r, source), source, path, "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list secret metadata"})
		return
	}
	rowsOpen := true
	closeRows := func() {
		if rowsOpen {
			_ = rows.Close()
			rowsOpen = false
		}
	}
	defer closeRows()
	keys := make([]string, 0)
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			closeRows()
			s.recordAuditEvent(r, "list", "failure", s.auditRequestActor(r, source), source, path, "storage_error")
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read secret metadata"})
			return
		}
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil {
		closeRows()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list secret metadata"})
		return
	}
	closeRows()
	s.recordAuditEvent(r, "list", "success", s.auditRequestActor(r, source), source, secretStoragePath(mount, path), "")
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"keys": keys}})
}

func (s *server) getSecret(w http.ResponseWriter, r *http.Request) {
	source, mount, path := "web", r.URL.Query().Get("mount"), r.PathValue("path")
	if mount == "" {
		mount = "kv"
	}
	if !validSecretMount(mount) || !validSecretPath(path) {
		writeInvalidSecretPath(w)
		return
	}
	access, ok := s.webSecretAccessForRequest(w, r)
	if !ok {
		return
	}
	allowed, err := s.secretMountAllowed(access, mount)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify secret access"})
		return
	}
	if !allowed {
		s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, secretStoragePath(mount, path), "scope_denied")
		denySecretScope(w)
		return
	}
	path = secretStoragePath(mount, path)
	if r.URL.Query().Get("metadata") == "true" {
		current, createdAt, updatedAt, versions, err := s.secretVersionSummaries(path)
		if err != nil {
			detail := "storage_error"
			status := http.StatusInternalServerError
			message := "could not read secret versions"
			if err == sql.ErrNoRows {
				detail = "not_found"
				status = http.StatusNotFound
				message = "secret not found"
			}
			s.recordAuditEvent(r, "read_metadata", "failure", s.auditRequestActor(r, source), source, path, detail)
			writeJSON(w, status, map[string]string{"error": message})
			return
		}
		s.recordAuditEvent(
			r, "read_metadata", "success", s.auditRequestActor(r, source), source, path,
			fmt.Sprintf("current_version=%d", current),
		)
		writeJSON(w, http.StatusOK, map[string]any{
			"current_version": current,
			"created_at":      createdAt,
			"updated_at":      updatedAt,
			"versions":        versions,
		})
		return
	}
	var requestedVersion *int64
	if versionValue := r.URL.Query().Get("version"); versionValue != "" {
		version, err := strconv.ParseInt(versionValue, 10, 64)
		if err != nil || version < 1 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "version must be a positive integer"})
			return
		}
		requestedVersion = &version
	}
	versionRecord, err := s.readSecretVersion(path, requestedVersion)
	if err != nil {
		version := versionRecord.Version
		if version == 0 && requestedVersion != nil {
			version = *requestedVersion
		}
		if err == sql.ErrNoRows || errors.Is(err, errSecretDeleted) || errors.Is(err, errSecretDestroyed) {
			s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, path, auditVersionDetail("not_found", version))
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "secret not found"})
		} else {
			s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, path, auditVersionDetail("storage_error", version))
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read secret"})
		}
		return
	}
	plaintext, err := s.decryptSecret(versionRecord.Data.String)
	if err != nil {
		s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, path, auditVersionDetail("storage_error", versionRecord.Version))
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "invalid stored secret"})
		return
	}
	var data map[string]any
	if err := json.Unmarshal(plaintext, &data); err != nil {
		s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, path, auditVersionDetail("storage_error", versionRecord.Version))
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "invalid stored secret"})
		return
	}
	s.recordAuditEvent(r, "read", "success", s.auditRequestActor(r, source), source, path, auditVersionDetail("", versionRecord.Version))
	writeJSON(w, http.StatusOK, map[string]any{"data": data, "version": versionRecord.Version})
}

func (s *server) putSecret(w http.ResponseWriter, r *http.Request) {
	source, mount, path := "web", r.URL.Query().Get("mount"), r.PathValue("path")
	if mount == "" {
		mount = "kv"
	}
	if !validSecretMount(mount) || !validSecretPath(path) {
		writeInvalidSecretPath(w)
		return
	}
	access, ok := s.webSecretAccessForRequest(w, r)
	if !ok {
		return
	}
	allowed, err := s.secretMountAllowed(access, mount)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify secret access"})
		return
	}
	if !allowed {
		s.recordAuditEvent(r, "update", "failure", s.auditRequestActor(r, source), source, secretStoragePath(mount, path), "scope_denied")
		denySecretScope(w)
		return
	}
	path = secretStoragePath(mount, path)
	action := "create"
	var currentVersion int64
	if err := s.secretsDB.QueryRow("SELECT current_version FROM secrets WHERE path = ?", path).Scan(&currentVersion); err == nil {
		action = "update"
	} else if err != sql.ErrNoRows {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not store secret"})
		return
	}
	var req secretRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Data == nil {
		s.recordAuditEvent(r, action, "failure", s.auditRequestActor(r, source), source, path, "invalid_request")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid secret data"})
		return
	}
	if req.Options.CAS != nil && *req.Options.CAS < 0 {
		s.recordAuditEvent(r, action, "failure", s.auditRequestActor(r, source), source, path, "invalid_request")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "compare-and-set version must not be negative"})
		return
	}
	plaintext, err := json.Marshal(req.Data)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid secret data"})
		return
	}
	encrypted, err := s.encryptSecret(plaintext)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not store secret"})
		return
	}
	version, created, err := s.writeSecretVersionForRequest(r, path, encrypted, plaintext, s.auditRequestActor(r, source), req.Options.CAS)
	if err != nil {
		if errors.Is(err, errSecretCASMismatch) {
			detail := "cas_mismatch"
			if req.Options.CAS != nil {
				detail += fmt.Sprintf(";expected_version=%d", *req.Options.CAS)
			}
			if currentVersion > 0 {
				detail += fmt.Sprintf(";current_version=%d", currentVersion)
			}
			s.recordAuditEvent(r, action, "failure", s.auditRequestActor(r, source), source, path, detail)
			writeJSON(w, http.StatusConflict, map[string]string{"error": "secret version changed; read the latest version and retry"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not store secret"})
		return
	}
	if created {
		action = "create"
	}
	unchanged := !created && version == currentVersion
	detail := auditVersionDetail("", version)
	if unchanged {
		detail = "unchanged;" + detail
	}
	s.recordAuditEvent(r, action, "success", s.auditRequestActor(r, source), source, path, detail)
	writeJSON(w, http.StatusOK, map[string]any{"path": path, "version": version, "unchanged": unchanged})
}

func (s *server) deleteSecret(w http.ResponseWriter, r *http.Request) {
	source, mount, path := "web", r.URL.Query().Get("mount"), r.PathValue("path")
	if mount == "" {
		mount = "kv"
	}
	if !validSecretMount(mount) || !validSecretPath(path) {
		writeInvalidSecretPath(w)
		return
	}
	access, ok := s.webSecretAccessForRequest(w, r)
	if !ok {
		return
	}
	allowed, err := s.secretMountAllowed(access, mount)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify secret access"})
		return
	}
	if !allowed {
		s.recordAuditEvent(r, "delete", "failure", s.auditRequestActor(r, source), source, secretStoragePath(mount, path), "scope_denied")
		denySecretScope(w)
		return
	}
	path = secretStoragePath(mount, path)
	version, found, err := s.softDeleteCurrentSecret(path)
	if err != nil {
		s.recordAuditEvent(r, "delete", "failure", s.auditRequestActor(r, source), source, path, "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not delete secret"})
		return
	}
	detail := "no_current_version"
	if found {
		detail = auditVersionDetail("", version)
	}
	s.recordAuditEvent(r, "delete", "success", s.auditRequestActor(r, source), source, path, detail)
	writeJSON(w, http.StatusOK, map[string]string{"path": path})
}

func (s *server) listSecrets(w http.ResponseWriter, r *http.Request) {
	mount := r.URL.Query().Get("mount")
	if mount == "" {
		mount = "kv"
	}
	if !validSecretMount(mount) {
		writeInvalidSecretPath(w)
		return
	}
	access, ok := s.webSecretAccessForRequest(w, r)
	if !ok {
		return
	}
	if access.empty() {
		s.recordAuditEvent(r, "list", "failure", s.auditRequestActor(r, "web"), "web", "*", "scope_denied")
		denySecretScope(w)
		return
	}
	allowed, err := s.secretMountAllowed(access, mount)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify secret access"})
		return
	}
	if !allowed {
		s.recordAuditEvent(r, "list", "failure", s.auditRequestActor(r, "web"), "web", mount, "scope_denied")
		denySecretScope(w)
		return
	}
	rows, err := s.visibleSecretPaths(access, mount)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list secrets"})
		return
	}
	defer rows.Close()
	paths := []string{}
	for rows.Next() {
		var path string
		if err := rows.Scan(&path); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read secrets"})
			return
		}
		paths = append(paths, path)
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list secrets"})
		return
	}
	s.recordAuditEvent(r, "list", "success", s.auditRequestActor(r, "web"), "web", mount, "")
	writeJSON(w, http.StatusOK, paths)
}

func validSecretPath(path string) bool {
	segments := strings.Split(path, "/")
	if len(segments) == 0 {
		return false
	}
	for _, segment := range segments {
		if len(segment) < 1 || len(segment) > 127 {
			return false
		}
		for _, char := range segment {
			if (char < 'a' || char > 'z') &&
				(char < 'A' || char > 'Z') &&
				(char < '0' || char > '9') &&
				char != '-' {
				return false
			}
		}
	}
	return true
}

func writeInvalidSecretPath(w http.ResponseWriter) {
	writeJSON(w, http.StatusBadRequest, map[string]string{
		"error": "invalid secret path: each segment must be 1-127 characters and contain only letters, numbers, or hyphens",
	})
}

func (s *server) browseSecrets(w http.ResponseWriter, r *http.Request) {
	mount := r.URL.Query().Get("mount")
	if mount == "" {
		mount = "kv"
	}
	if !validSecretMount(mount) {
		writeInvalidSecretPath(w)
		return
	}
	access, ok := s.webSecretAccessForRequest(w, r)
	if !ok {
		return
	}
	if access.empty() {
		s.recordAuditEvent(r, "list", "failure", s.auditRequestActor(r, "web"), "web", "*", "scope_denied")
		denySecretScope(w)
		return
	}

	allowed, err := s.secretMountAllowed(access, mount)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify secret access"})
		return
	}
	if !allowed {
		s.recordAuditEvent(r, "list", "failure", s.auditRequestActor(r, "web"), "web", mount, "scope_denied")
		denySecretScope(w)
		return
	}
	search := r.URL.Query().Get("q")
	if len(search) > 256 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "search query must not exceed 256 characters"})
		return
	}
	all := r.URL.Query().Get("all") == "true"
	selected := strings.TrimSpace(r.URL.Query().Get("group"))
	if all {
		selected = ""
	} else if selected != "" && !validSecretPath(selected) {
		writeInvalidSecretPath(w)
		return
	}
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || (limit != 10 && limit != 20 && limit != 50 && limit != 100) {
		limit = 20
	}
	offset, err := strconv.Atoi(r.URL.Query().Get("offset"))
	if err != nil || offset < 0 {
		offset = 0
	}
	page, err := secretbrowser.List(r.Context(), s.secretsDB, secretbrowser.Query{
		Mount: mount, Group: selected, All: all, Search: search, Limit: limit, Offset: offset,
	})
	if err != nil {
		log.Printf("ERROR: could not query secret browser: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list secrets"})
		return
	}
	writeJSON(w, http.StatusOK, page)
}
