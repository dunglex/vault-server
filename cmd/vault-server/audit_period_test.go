package main

import (
	"path/filepath"
	"testing"
	"time"
)

func TestAuditPartitionFormatsUTCPeriods(t *testing.T) {
	at := time.Date(2026, time.December, 31, 23, 30, 0, 0, time.FixedZone("UTC+2", 2*60*60))
	tests := []struct {
		period string
		want   string
	}{
		{auditPeriodDay, "2026-12-31"},
		{auditPeriodWeek, "2026-W53"},
		{auditPeriodMonth, "2026-12"},
		{auditPeriodQuarter, "2026-Q4"},
		{auditPeriodYear, "2026"},
	}
	for _, test := range tests {
		t.Run(test.period, func(t *testing.T) {
			if got := auditPartition(test.period, at); got != test.want {
				t.Fatalf("auditPartition(%q) = %q, want %q", test.period, got, test.want)
			}
		})
	}
}

func TestAuditStoreSeparatesRecordsByMonth(t *testing.T) {
	basePath := filepath.Join(t.TempDir(), "audit.db")
	store, err := openAuditStore(basePath, auditTestPassword, auditPeriodMonth)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	january := time.Date(time.Now().UTC().Year(), time.January, 2, 12, 0, 0, 0, time.UTC)
	february := january.AddDate(0, 1, 0)
	for _, at := range []time.Time{january, february} {
		if err := store.Record(at.Unix(), "period_test", "success", "admin", "127.0.0.1", "test", "secret", ""); err != nil {
			t.Fatal(err)
		}
	}

	partitions, err := store.AvailablePartitions()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{auditPartition(auditPeriodMonth, january), auditPartition(auditPeriodMonth, february)} {
		found := false
		for _, partition := range partitions {
			found = found || partition == want
		}
		if !found {
			t.Errorf("missing monthly partition %q in %q", want, partitions)
		}
	}
}

func TestDisabledAuditPeriodDoesNotOpenStore(t *testing.T) {
	store, err := openAuditStore(filepath.Join(t.TempDir(), "audit.db"), auditTestPassword, auditPeriodNone)
	if err != nil {
		t.Fatal(err)
	}
	if store != nil {
		_ = store.Close()
		t.Fatal("disabled audit opened a store")
	}
}
