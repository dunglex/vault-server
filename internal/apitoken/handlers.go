package apitoken

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func (h *Handler) Create(w http.ResponseWriter, r *http.Request) {
	session, authorized := h.deps.Session(r)
	if !authorized {
		h.deps.Audit(r, "create_token", "failure", "anonymous", "web", "api-token", "unauthorized")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if !h.deps.IsHTTPS(r) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "HTTPS is required to create tokens and client credentials"})
		return
	}
	var req struct {
		Name          string   `json:"name"`
		ExpiresInDays *int     `json:"expires_in_days"`
		Mounts        []string `json:"mounts"`
		Readonly      bool     `json:"readonly"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.deps.Audit(r, "create_token", "failure", h.deps.Actor(r, "web"), "web", "api-token", "invalid_request")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > 128 {
		h.deps.Audit(r, "create_token", "failure", h.deps.Actor(r, "web"), "web", "api-token", "invalid_name")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required and must be at most 128 characters"})
		return
	}
	mounts, err := h.deps.NormalizeMounts(req.Mounts)
	if err != nil {
		h.deps.Audit(r, "create_token", "failure", h.deps.Actor(r, "web"), "web", "api-token", "invalid_secret_mounts")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := h.deps.RequireActiveMounts(mounts); err != nil {
		h.deps.Audit(r, "create_token", "failure", h.deps.Actor(r, "web"), "web", "api-token", "mount_not_found")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if session.Role != "admin" {
		if !h.deps.AllowMounts(w, r, mounts) {
			return
		}
	}
	encodedMounts, err := h.deps.EncodeMounts(mounts)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not encode API token mounts"})
		return
	}
	lifetime := DefaultLifetime
	if req.ExpiresInDays != nil {
		maxDays := int(MaxLifetime / (24 * time.Hour))
		if *req.ExpiresInDays < 1 || *req.ExpiresInDays > maxDays {
			h.deps.Audit(r, "create_token", "failure", h.deps.Actor(r, "web"), "web", "api-token", "invalid_expiration")
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "expires_in_days must be between 1 and 365",
			})
			return
		}
		lifetime = time.Duration(*req.ExpiresInDays) * 24 * time.Hour
	}

	tokenBytes := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, tokenBytes); err != nil {
		h.deps.Audit(r, "create_token", "failure", h.deps.Actor(r, "web"), "web", "api-token", "random_generation_failed")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create API token"})
		return
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	tokenHash := sha256.Sum256([]byte(token))
	createdAt := time.Now().UTC().Truncate(time.Second)
	expiresAt := createdAt.Add(lifetime)
	tx, err := h.db.Begin()
	if err != nil {
		h.deps.Audit(r, "create_token", "failure", h.deps.Actor(r, "web"), "web", "api-token", "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create API token"})
		return
	}
	defer tx.Rollback()

	// Check if mTLS enforcement is enabled in the server settings
	var mtlsSetting string
	if err := tx.QueryRow("SELECT value FROM server_settings WHERE key = 'enforce_mtls'").Scan(&mtlsSetting); err != nil && err != sql.ErrNoRows {
		h.deps.Audit(r, "create_token", "failure", h.deps.Actor(r, "web"), "web", "api-token", "settings_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read mTLS settings"})
		return
	}
	enforceMTLS := mtlsSetting == "true"
	var nameExists bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM api_tokens WHERE name = ?)", req.Name).Scan(&nameExists); err != nil {
		h.deps.Audit(r, "create_token", "failure", h.deps.Actor(r, "web"), "web", "api-token", "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not check API token name"})
		return
	}
	if nameExists {
		h.deps.Audit(r, "create_token", "failure", h.deps.Actor(r, "web"), "web", "api-token", "duplicate_name")
		writeJSON(w, http.StatusConflict, map[string]string{"error": "an API token with this name already exists"})
		return
	}
	result, err := tx.Exec(
		"INSERT INTO api_tokens(name, token_hash, created_at, expires_at, secret_mounts, created_by, readonly) VALUES (?, ?, ?, ?, ?, ?, ?)",
		req.Name,
		hex.EncodeToString(tokenHash[:]),
		createdAt.Unix(),
		expiresAt.Unix(),
		encodedMounts,
		session.Username,
		req.Readonly,
	)
	if err != nil {
		h.deps.Audit(r, "create_token", "failure", h.deps.Actor(r, "web"), "web", "api-token", "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create API token"})
		return
	}
	id, err := result.LastInsertId()
	if err != nil {
		h.deps.Audit(r, "create_token", "failure", h.deps.Actor(r, "web"), "web", "api-token", "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create API token"})
		return
	}
	var issued ClientCertificate
	if enforceMTLS {
		issued, err = h.deps.IssueCertificate(id, expiresAt)
		if err != nil {
			h.deps.Audit(r, "create_token", "failure", h.deps.Actor(r, "web"), "web", "api-token", "certificate_error")
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not issue client certificate"})
			return
		}
		if err := h.deps.SaveCertificate(tx, id, issued); err != nil {
			h.deps.Audit(r, "create_token", "failure", h.deps.Actor(r, "web"), "web", "api-token", "certificate_storage_error")
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save client certificate"})
			return
		}
	}
	if err := tx.Commit(); err != nil {
		h.deps.Audit(r, "create_token", "failure", h.deps.Actor(r, "web"), "web", "api-token", "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create API token"})
		return
	}
	h.deps.Audit(r, "create_token", "success", h.deps.Actor(r, "web"), "web", "api-token:"+strconv.FormatInt(id, 10), "")
	response := map[string]any{
		"id":         id,
		"name":       req.Name,
		"token":      token,
		"created_at": createdAt.UTC().Format(time.RFC3339),
		"expires_at": expiresAt.UTC().Format(time.RFC3339),
		"mounts":     mounts,
		"readonly":   req.Readonly,
	}
	if enforceMTLS {
		response["client_certificate"] = issued.Certificate
		response["client_private_key"] = issued.PrivateKey
		response["client_certificate_expires_at"] = issued.ExpiresAt.UTC().Format(time.RFC3339)
	}
	writeJSON(w, http.StatusCreated, response)
}

func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	session, ok := h.deps.Session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	query := `
		SELECT tokens.id, tokens.name, tokens.created_at, tokens.expires_at, tokens.revoked_at, tokens.secret_mounts, tokens.readonly,
		       MAX(certificates.not_after)
		FROM api_tokens AS tokens
		LEFT JOIN managed_client_certificates AS certificates
		  ON certificates.token_id = tokens.id AND certificates.revoked_at IS NULL
	`
	args := []any{}
	if session.Role == "operator" {
		query += " WHERE tokens.created_by = ?"
		args = append(args, session.Username)
	}
	query += `
		GROUP BY tokens.id, tokens.name, tokens.created_at, tokens.expires_at, tokens.revoked_at, tokens.secret_mounts, tokens.readonly
		ORDER BY tokens.created_at DESC, tokens.id DESC`
	rows, err := h.db.Query(query, args...)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list API tokens"})
		return
	}
	defer rows.Close()

	tokens := make([]map[string]any, 0)
	for rows.Next() {
		var id, createdAt, expiresAt int64
		var revokedAt, certificateExpiresAt sql.NullInt64
		var name, encodedMounts string
		var readonly bool
		if err := rows.Scan(&id, &name, &createdAt, &expiresAt, &revokedAt, &encodedMounts, &readonly, &certificateExpiresAt); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read API tokens"})
			return
		}
		mounts, err := h.deps.DecodeMounts(encodedMounts)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read API token secret mounts"})
			return
		}
		item := map[string]any{
			"id":              id,
			"name":            name,
			"created_at":      time.Unix(createdAt, 0).UTC().Format(time.RFC3339),
			"expires_at":      time.Unix(expiresAt, 0).UTC().Format(time.RFC3339),
			"expired":         expiresAt <= time.Now().Unix(),
			"revoked":         revokedAt.Valid,
			"has_certificate": certificateExpiresAt.Valid && certificateExpiresAt.Int64 > time.Now().Unix(),
			"mounts":          mounts,
			"readonly":        readonly,
		}
		if certificateExpiresAt.Valid {
			item["certificate_expires_at"] = time.Unix(certificateExpiresAt.Int64, 0).UTC().Format(time.RFC3339)
		}
		tokens = append(tokens, item)
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list API tokens"})
		return
	}
	writeJSON(w, http.StatusOK, tokens)
}

func (h *Handler) Revoke(w http.ResponseWriter, r *http.Request) {
	session, ok := h.deps.Session(r)
	if !ok {
		h.deps.Audit(r, "revoke_token", "failure", "anonymous", "web", "api-token", "unauthorized")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		h.deps.Audit(r, "revoke_token", "failure", h.deps.Actor(r, "web"), "web", "api-token", "invalid_token_id")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid token id"})
		return
	}
	resource := "api-token:" + strconv.FormatInt(id, 10)
	if session.Role != "admin" {
		owned, err := h.OwnsToken(id, session.Username)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify API token ownership"})
			return
		}
		if !owned {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "active API token not found"})
			return
		}
	}
	tx, err := h.db.Begin()
	if err != nil {
		h.deps.Audit(r, "revoke_token", "failure", h.deps.Actor(r, "web"), "web", resource, "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not revoke API token"})
		return
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	result, err := tx.Exec("UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL", now, id)
	if err != nil {
		h.deps.Audit(r, "revoke_token", "failure", h.deps.Actor(r, "web"), "web", resource, "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not revoke API token"})
		return
	}
	if _, err := tx.Exec(
		"UPDATE managed_client_certificates SET revoked_at = ? WHERE token_id = ? AND revoked_at IS NULL",
		now, id,
	); err != nil {
		h.deps.Audit(r, "revoke_token", "failure", h.deps.Actor(r, "web"), "web", resource, "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not revoke API token"})
		return
	}
	affected, err := result.RowsAffected()
	if err != nil || affected != 1 {
		h.deps.Audit(r, "revoke_token", "failure", h.deps.Actor(r, "web"), "web", resource, "active_token_not_found")
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "active API token not found"})
		return
	}
	if err := tx.Commit(); err != nil {
		h.deps.Audit(r, "revoke_token", "failure", h.deps.Actor(r, "web"), "web", resource, "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not revoke API token"})
		return
	}
	h.deps.Audit(r, "revoke_token", "success", h.deps.Actor(r, "web"), "web", resource, "")
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (h *Handler) OwnsToken(id int64, username string) (bool, error) {
	var owned bool
	err := h.db.QueryRow(
		"SELECT EXISTS(SELECT 1 FROM api_tokens WHERE id = ? AND created_by = ?)",
		id, username,
	).Scan(&owned)
	return owned, err
}
