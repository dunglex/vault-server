package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func (s *server) recordAuditEvent(r *http.Request, action, outcome, actor, source, resource, detail string) {
	if s.auditStore == nil {
		return
	}
	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = "unknown"
	}
	if len(actor) > 128 {
		actor = actor[:128]
	}
	if len(resource) > 1024 {
		resource = resource[:1024]
	}
	if len(detail) > 1024 {
		detail = detail[:1024]
	}
	err := s.auditStore.recordForRequest(r, time.Now().UTC().Unix(), action, outcome, actor, s.clientIP(r), source, resource, detail)
	if err != nil {
		log.Printf("WARNING: could not write audit event %s/%s: %v", action, outcome, err)
	}
}

func (s *server) auditRequestActor(r *http.Request, source string) string {
	if source == "web" {
		if cookie, err := r.Cookie("vault_session"); err == nil {
			s.mu.Lock()
			session, ok := s.sessions[cookie.Value]
			s.mu.Unlock()
			if ok {
				return session.username
			}
		}
		if session, ok := s.sessionFromRequest(r); ok {
			return session.username
		}
		return "anonymous"
	}
	token := r.Header.Get("X-Vault-Token")
	if token == "" {
		token = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	}
	if token == "" {
		return "anonymous"
	}
	sum := sha256.Sum256([]byte(token))
	return "api-token:" + hex.EncodeToString(sum[:6])
}

func (s *server) listAuditEvents(w http.ResponseWriter, r *http.Request) {
	if !s.requireOperatorAudit(w, r) {
		return
	}
	access, ok := s.webSecretAccessForRequest(w, r)
	if !ok {
		return
	}

	if s.auditStore == nil {
		writeJSON(w, http.StatusGone, map[string]string{"error": "audit recording is disabled"})
		return
	}
	partition := strings.TrimSpace(r.URL.Query().Get("partition"))
	if partition == "" {
		partition = strings.TrimSpace(r.URL.Query().Get("year"))
	}
	period := s.auditStore.period
	if partition == "" {
		partition = auditPartition(period, time.Now().UTC())
	} else if _, _, err := auditPartitionStartEnd(auditPeriodYear, partition); err == nil {
		period = auditPeriodYear
	}
	partitionStart, partitionEnd, err := auditPartitionStartEnd(period, partition)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid audit partition"})
		return
	}
	partitions, err := s.auditStore.AvailablePartitions()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list audit partitions"})
		return
	}
	partitionExists := false
	for _, available := range partitions {
		if available == partition {
			partitionExists = true
			break
		}
	}
	if !partitionExists {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no audit database for selected partition"})
		return
	}

	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	offset, err := strconv.Atoi(r.URL.Query().Get("offset"))
	if err != nil || offset < 0 {
		offset = 0
	}

	conditions := []string{"1 = 1"}
	args := make([]any, 0)
	addFilter := func(column, value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		conditions = append(conditions, column+" = ?")
		args = append(args, value)
	}
	addFilter("action", r.URL.Query().Get("action"))
	addFilter("outcome", r.URL.Query().Get("outcome"))
	addFilter("actor", r.URL.Query().Get("actor"))
	addFilter("source", r.URL.Query().Get("source"))
	if !access.unrestricted {
		scopeFilter, scopeArgs := auditResourceScopeFilter(access, s.auditRequestActor(r, "web"))
		conditions = append(conditions, scopeFilter)
		args = append(args, scopeArgs...)
	}

	if search := strings.TrimSpace(r.URL.Query().Get("q")); search != "" {
		conditions = append(conditions, "(actor LIKE ? OR resource LIKE ? OR detail LIKE ?)")
		pattern := "%" + search + "%"
		args = append(args, pattern, pattern, pattern)
	}
	if from, ok := parseAuditDate(r.URL.Query().Get("from")); ok {
		if from.Before(partitionStart) || !from.Before(partitionEnd) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "from date must be in selected partition"})
			return
		}
		conditions = append(conditions, "created_at >= ?")
		args = append(args, from.Unix())
	} else if strings.TrimSpace(r.URL.Query().Get("from")) != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid from date"})
		return
	}
	if to, ok := parseAuditDate(r.URL.Query().Get("to")); ok {
		if to.Before(partitionStart) || !to.Before(partitionEnd) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "to date must be in selected partition"})
			return
		}
		conditions = append(conditions, "created_at < ?")
		args = append(args, to.Add(24*time.Hour).Unix())
	} else if strings.TrimSpace(r.URL.Query().Get("to")) != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid to date"})
		return
	}

	where := strings.Join(conditions, " AND ")
	var result map[string]any
	err = s.auditStore.withPartition(partition, func(db *sql.DB) error {
		var queryErr error
		result, queryErr = queryAuditEvents(db, partition, where, args, limit, offset, access.unrestricted)
		return queryErr
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not query selected audit partition"})
		return
	}
	session, _ := s.sessionFromRequest(r)
	if err := s.addAuditTokenNames(result, session.username, access.unrestricted); err != nil {
		log.Printf("ERROR: could not resolve audit token names: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not resolve audit token names"})
		return
	}
	if err := s.addAuditEngines(result); err != nil {
		log.Printf("ERROR: could not resolve audit engines: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not resolve audit engines"})
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *server) addAuditEngines(result map[string]any) error {
	events, ok := result["events"].([]map[string]any)
	if !ok {
		return nil
	}
	rows, err := s.secretsDB.Query("SELECT name FROM secret_mounts ORDER BY length(name) DESC, name")
	if err != nil {
		return fmt.Errorf("list audit engines: %w", err)
	}
	engines := make([]string, 0)
	for rows.Next() {
		var engine string
		if err := rows.Scan(&engine); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read audit engine: %w", err)
		}
		engines = append(engines, engine)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close audit engine list: %w", err)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate audit engines: %w", err)
	}
	for _, event := range events {
		resource, _ := event["resource"].(string)
		for _, engine := range engines {
			if resource == engine || strings.HasPrefix(resource, engine+"/") {
				event["engine"] = engine
				break
			}
		}
		if _, found := event["engine"]; !found {
			event["engine"] = ""
		}
	}
	return nil
}

func (s *server) addAuditTokenNames(result map[string]any, actor string, unrestricted bool) error {
	events, ok := result["events"].([]map[string]any)
	if !ok {
		return nil
	}
	namesByID := make(map[string]string)
	namesByFingerprint := make(map[string]string)
	rows, err := s.db.Query(`
		SELECT id, name, token_hash
		FROM api_tokens
		WHERE (? = 1 OR COALESCE(created_by, '') = ?)`, unrestricted, actor)
	if err != nil {
		return fmt.Errorf("list API token metadata: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, name, hash string
		if err := rows.Scan(&id, &name, &hash); err != nil {
			return fmt.Errorf("read API token metadata: %w", err)
		}
		namesByID[id] = name
		if len(hash) >= 12 {
			namesByFingerprint[hash[:12]] = name
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read API token metadata: %w", err)
	}
	for _, event := range events {
		resource, _ := event["resource"].(string)
		eventActor, _ := event["actor"].(string)
		name := ""
		if strings.HasPrefix(resource, "api-token:") {
			name = namesByID[strings.TrimPrefix(resource, "api-token:")]
		}
		if name == "" && strings.HasPrefix(eventActor, "api-token:") {
			name = namesByFingerprint[strings.TrimPrefix(eventActor, "api-token:")]
		}
		if name != "" {
			event["token_name"] = name
		}
	}
	return nil
}

func queryAuditEvents(
	db *sql.DB,
	partition string,
	where string,
	args []any,
	limit int,
	offset int,
	countTotal bool,
) (map[string]any, error) {
	total := 0
	if countTotal {
		if err := db.QueryRow("SELECT COUNT(*) FROM audit_events WHERE "+where, args...).Scan(&total); err != nil {
			return nil, fmt.Errorf("count audit events: %w", err)
		}
	}
	fetchLimit := limit
	if !countTotal {
		fetchLimit++
	}
	queryArgs := append(append([]any{}, args...), fetchLimit, offset)
	rows, err := db.Query(`
		SELECT id, created_at, action, outcome, actor, client_ip, source, resource, detail
		FROM audit_events
		WHERE `+where+`
		ORDER BY created_at DESC, id DESC
		LIMIT ? OFFSET ?`, queryArgs...)
	if err != nil {
		return nil, fmt.Errorf("list audit events: %w", err)
	}
	defer rows.Close()

	events := make([]map[string]any, 0)
	for rows.Next() {
		var id, createdAt int64
		var action, outcome, actor, clientIP, source, resource, detail string
		if err := rows.Scan(&id, &createdAt, &action, &outcome, &actor, &clientIP, &source, &resource, &detail); err != nil {
			return nil, fmt.Errorf("read audit event: %w", err)
		}
		events = append(events, map[string]any{
			"id":         id,
			"created_at": time.Unix(createdAt, 0).UTC().Format(time.RFC3339),
			"action":     action,
			"outcome":    outcome,
			"actor":      actor,
			"client_ip":  clientIP,
			"source":     source,
			"resource":   resource,
			"detail":     detail,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read audit events: %w", err)
	}
	hasMore := false
	if !countTotal && len(events) > limit {
		hasMore = true
		events = events[:limit]
		total = offset + len(events) + 1
	} else if !countTotal {
		total = offset + len(events)
	}
	result := map[string]any{
		"partition": partition,
		"events":    events,
		"total":     total,
		"limit":     limit,
		"offset":    offset,
		"has_more":  hasMore,
	}
	if year, err := strconv.Atoi(partition); err == nil && len(partition) == 4 {
		result["year"] = year
	}
	return result, nil
}

func auditResourceScopeFilter(access secretMountAccess, actor string) (string, []any) {
	if access.unrestricted {
		return "", nil
	}
	conditions := []string{
		`(
			audit_events.action = 'list'
			AND audit_events.source = 'api'
			AND audit_events.resource = ''
		)`,
		`(
			audit_events.action = 'list'
			AND audit_events.source = 'web'
			AND audit_events.resource = '*'
			AND audit_events.actor = ?
		)`,
		`audit_events.actor = ?`,
	}
	args := []any{actor, actor}
	for _, mount := range access.mounts {
		conditions = append(conditions, `(
			audit_events.resource = ?
			OR substr(audit_events.resource, 1, length(?) + 1) = ? || '/'
			OR substr(?, 1, length(audit_events.resource) + 1) = audit_events.resource || '/'
		)`)
		args = append(args, mount, mount, mount, mount)
	}
	return "(" + strings.Join(conditions, " OR ") + ")", args
}

func (s *server) listAuditYears(w http.ResponseWriter, r *http.Request) {
	session, ok := s.sessionFromRequest(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if session.role == "operator" {
		enabled, err := s.operatorAuditEnabled()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify audit access"})
			return
		}
		if !enabled {
			writeJSON(w, http.StatusOK, map[string]any{
				"enabled":    false,
				"period":     auditPeriodNone,
				"partitions": []string{},
				"years":      []int{},
			})
			return
		}
	}
	access, ok := s.webSecretAccessForRequest(w, r)
	if !ok {
		return
	}
	if s.auditStore == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"period": auditPeriodNone, "partitions": []string{}, "years": []int{},
		})
		return
	}
	partitions, err := s.auditStore.AvailablePartitions()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list audit partitions"})
		return
	}
	if !access.unrestricted {
		filter, args := auditResourceScopeFilter(access, s.auditRequestActor(r, "web"))
		visiblePartitions := make([]string, 0, len(partitions))
		for _, partition := range partitions {
			hasEvents := false
			if err := s.auditStore.withPartition(partition, func(db *sql.DB) error {
				return db.QueryRow("SELECT EXISTS (SELECT 1 FROM audit_events WHERE "+filter+")", args...).Scan(&hasEvents)
			}); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not query audit partitions"})
				return
			}
			if hasEvents {
				visiblePartitions = append(visiblePartitions, partition)
			}
		}
		if len(visiblePartitions) == 0 {
			visiblePartitions = append(visiblePartitions, auditPartition(s.auditStore.period, time.Now().UTC()))
		}
		partitions = visiblePartitions
	}
	years := make([]int, 0)
	for _, partition := range partitions {
		if year, err := strconv.Atoi(partition); err == nil && len(partition) == 4 {
			years = append(years, year)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":    true,
		"period":     s.auditStore.period,
		"partitions": partitions,
		"years":      years,
	})
}

func (s *server) verifyAuditIntegrity(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	if s.auditStore == nil {
		writeJSON(w, http.StatusGone, map[string]string{"error": "audit recording is disabled"})
		return
	}
	partition := strings.TrimSpace(r.URL.Query().Get("partition"))
	if partition == "" {
		partition = strings.TrimSpace(r.URL.Query().Get("year"))
	}
	if partition == "" {
		partition = auditPartition(s.auditStore.period, time.Now().UTC())
	}
	partitions, err := s.auditStore.AvailablePartitions()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list audit years"})
		return
	}
	exists := false
	for _, available := range partitions {
		if available == partition {
			exists = true
			break
		}
	}
	if !exists {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no audit database for selected partition"})
		return
	}
	result, err := s.auditStore.VerifyPartition(partition)
	if err != nil {
		log.Printf("ERROR: could not verify audit integrity for %s: %v", partition, err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify selected audit partition"})
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *server) requireOperatorAudit(w http.ResponseWriter, r *http.Request) bool {
	session, ok := s.sessionFromRequest(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return false
	}
	if session.role != "operator" {
		return true
	}
	enabled, err := s.operatorAuditEnabled()
	if err != nil {
		log.Printf("ERROR: could not read operator audit setting: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify audit access"})
		return false
	}
	if !enabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "operator audit access is disabled"})
		return false
	}
	return true
}

func parseAuditDate(value string) (time.Time, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, false
	}
	parsed, err := time.Parse("2006-01-02", value)
	return parsed, err == nil
}
