package main

import (
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	auditPeriodSetting = "audit_period"

	auditPeriodNone    = "none"
	auditPeriodDay     = "day"
	auditPeriodWeek    = "week"
	auditPeriodMonth   = "month"
	auditPeriodQuarter = "quarter"
	auditPeriodYear    = "year"
)

var auditPeriods = []string{
	auditPeriodNone,
	auditPeriodDay,
	auditPeriodWeek,
	auditPeriodMonth,
	auditPeriodQuarter,
	auditPeriodYear,
}

func normalizeAuditPeriod(value string) (string, error) {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" {
		return auditPeriodYear, nil
	}

	for _, period := range auditPeriods {
		if value == period {
			return value, nil
		}
	}
	return "", fmt.Errorf("audit period must be one of: %s", strings.Join(auditPeriods, ", "))
}

func readAuditPeriod(db *sql.DB) (string, error) {
	var tableExists bool
	if err := db.QueryRow(`
		SELECT EXISTS(
			SELECT 1 FROM sqlite_master
			WHERE type = 'table' AND name = 'server_settings'
		)`).Scan(&tableExists); err != nil {
		return "", fmt.Errorf("check audit period setting: %w", err)
	}
	if !tableExists {
		return auditPeriodYear, nil
	}
	var value string
	err := db.QueryRow(
		"SELECT value FROM server_settings WHERE key = ?",
		auditPeriodSetting,
	).Scan(&value)
	if err == sql.ErrNoRows {
		return auditPeriodYear, nil
	}
	if err != nil {
		return "", fmt.Errorf("read audit period setting: %w", err)
	}
	period, err := normalizeAuditPeriod(value)
	if err != nil {
		return "", fmt.Errorf("invalid stored audit period: %w", err)
	}
	return period, nil
}

func auditPartition(period string, at time.Time) string {
	at = at.UTC()
	switch period {
	case auditPeriodDay:
		return at.Format("2006-01-02")
	case auditPeriodWeek:
		year, week := at.ISOWeek()
		return fmt.Sprintf("%04d-W%02d", year, week)
	case auditPeriodMonth:
		return at.Format("2006-01")
	case auditPeriodQuarter:
		return fmt.Sprintf("%04d-Q%d", at.Year(), (int(at.Month())-1)/3+1)
	case auditPeriodYear:
		return at.Format("2006")
	default:
		return ""
	}
}

func auditPartitionStartEnd(period, partition string) (time.Time, time.Time, error) {
	var start time.Time
	switch period {
	case auditPeriodDay:
		value, err := time.Parse("2006-01-02", partition)
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid day audit partition")
		}
		return value, value.AddDate(0, 0, 1), nil
	case auditPeriodWeek:
		parts := strings.Split(partition, "-W")
		if len(parts) != 2 || len(parts[0]) != 4 || len(parts[1]) != 2 {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid week audit partition")
		}
		year, yearErr := strconv.Atoi(parts[0])
		week, weekErr := strconv.Atoi(parts[1])
		if yearErr != nil || weekErr != nil || year < 1970 || year > 9999 || week < 1 || week > 53 {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid week audit partition")
		}
		jan4 := time.Date(year, time.January, 4, 0, 0, 0, 0, time.UTC)
		start = jan4.AddDate(0, 0, -int(jan4.Weekday()-time.Monday)+((week-1)*7))
		isoYear, isoWeek := start.ISOWeek()
		if isoYear != year || isoWeek != week {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid week audit partition")
		}
		return start, start.AddDate(0, 0, 7), nil
	case auditPeriodMonth:
		value, err := time.Parse("2006-01", partition)
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid month audit partition")
		}
		return value, value.AddDate(0, 1, 0), nil
	case auditPeriodQuarter:
		parts := strings.Split(partition, "-Q")
		if len(parts) != 2 || len(parts[0]) != 4 || len(parts[1]) != 1 {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid quarter audit partition")
		}
		year, yearErr := strconv.Atoi(parts[0])
		quarter, quarterErr := strconv.Atoi(parts[1])
		if yearErr != nil || quarterErr != nil || year < 1970 || year > 9999 || quarter < 1 || quarter > 4 {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid quarter audit partition")
		}
		start = time.Date(year, time.Month((quarter-1)*3+1), 1, 0, 0, 0, 0, time.UTC)
		return start, start.AddDate(0, 3, 0), nil
	case auditPeriodYear:
		year, err := strconv.Atoi(partition)
		if err != nil || len(partition) != 4 || year < 1970 || year > 9999 {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid year audit partition")
		}
		start = time.Date(year, time.January, 1, 0, 0, 0, 0, time.UTC)
		return start, start.AddDate(1, 0, 0), nil
	default:
		return time.Time{}, time.Time{}, fmt.Errorf("audit is disabled")
	}
}
