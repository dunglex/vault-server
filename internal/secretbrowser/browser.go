package secretbrowser

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

type Group struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type Query struct {
	Mount  string
	Group  string
	All    bool
	Search string
	Limit  int
	Offset int
}

type Page struct {
	Mount  string   `json:"mount"`
	Groups []Group  `json:"groups"`
	Group  string   `json:"group"`
	Paths  []string `json:"paths"`
	Total  int      `json:"total"`
	Limit  int      `json:"limit"`
	Offset int      `json:"offset"`
	Search string   `json:"q"`
}

// List expects an authorized mount and validated group, limit, and offset.
func List(ctx context.Context, db *sql.DB, query Query) (Page, error) {
	page := Page{
		Mount: query.Mount, Groups: []Group{}, Paths: []string{},
		Limit: query.Limit, Offset: query.Offset, Search: query.Search,
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return page, fmt.Errorf("begin secret browser query: %w", err)
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, `
		SELECT rtrim(child_key, '/'), SUM(ref_count)
		FROM secret_listing
		WHERE parent_path = ?
		GROUP BY rtrim(child_key, '/')
		ORDER BY rtrim(child_key, '/')`, query.Mount)
	if err != nil {
		return page, fmt.Errorf("list secret groups: %w", err)
	}
	for rows.Next() {
		var group Group
		if err := rows.Scan(&group.Name, &group.Count); err != nil {
			_ = rows.Close()
			return page, fmt.Errorf("read secret group: %w", err)
		}
		page.Groups = append(page.Groups, group)
		page.Total += group.Count
	}
	if err := rows.Close(); err != nil {
		return page, fmt.Errorf("close secret groups: %w", err)
	}
	if err := rows.Err(); err != nil {
		return page, fmt.Errorf("iterate secret groups: %w", err)
	}

	if !query.All {
		page.Group = query.Group
		if page.Group == "" && len(page.Groups) > 0 {
			page.Group = page.Groups[0].Name
		}
	}
	// ASCII path segments make '/' to '0' an exact indexed prefix range.
	lower, upper := query.Mount+"/", query.Mount+"0"
	conditions := "s.path >= ? AND s.path < ?"
	args := []any{lower, upper}
	if page.Group != "" {
		lower = query.Mount + "/" + page.Group
		upper = lower + "0"
		conditions += " AND s.path >= ? AND s.path < ? AND (s.path = ? OR s.path >= ?)"
		args = append(args, lower, upper, lower, lower+"/")
		page.Total = 0
		for _, group := range page.Groups {
			if group.Name == page.Group {
				page.Total = group.Count
				break
			}
		}
	}
	if query.Search != "" {
		conditions += " AND instr(lower(substr(s.path, length(?) + 2)), ?) > 0"
		args = append(args, query.Mount, strings.ToLower(query.Search))
	}
	// The primary version index would also load encrypted payload pages.
	from := `
		FROM secrets s
		WHERE ` + conditions + `
		  AND EXISTS (
			SELECT 1 FROM secret_versions v INDEXED BY idx_secret_versions_visible
			WHERE v.path = s.path AND v.version = s.current_version
			  AND v.deleted_at IS NULL AND v.destroyed_at IS NULL
		  )`
	if query.Search != "" || strings.Contains(page.Group, "/") {
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) "+from, args...).Scan(&page.Total); err != nil {
			return page, fmt.Errorf("count matching secrets: %w", err)
		}
	}
	if page.Offset > page.Total {
		page.Offset = page.Total
	}
	pageArgs := append([]any{query.Mount}, args...)
	pageArgs = append(pageArgs, page.Limit, page.Offset)
	rows, err = tx.QueryContext(ctx, "SELECT substr(s.path, length(?) + 2) "+from+
		" ORDER BY s.path LIMIT ? OFFSET ?", pageArgs...)
	if err != nil {
		return page, fmt.Errorf("list secret page: %w", err)
	}
	for rows.Next() {
		var path string
		if err := rows.Scan(&path); err != nil {
			_ = rows.Close()
			return page, fmt.Errorf("read secret path: %w", err)
		}
		page.Paths = append(page.Paths, path)
	}
	if err := rows.Close(); err != nil {
		return page, fmt.Errorf("close secret page: %w", err)
	}
	if err := rows.Err(); err != nil {
		return page, fmt.Errorf("iterate secret page: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return page, fmt.Errorf("complete secret browser query: %w", err)
	}
	return page, nil
}
