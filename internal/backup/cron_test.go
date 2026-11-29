package backup

import (
	"testing"
	"time"

	"vault-server/internal/cron"
)

func TestCronUsesFiveFieldsAndRejectsSix(t *testing.T) {
	for _, expression := range []string{"0 2 * * *", "*/5 * * * *"} {
		if err := ValidateCron(expression); err != nil {
			t.Errorf("ValidateCron(%q): %v", expression, err)
		}
	}
	for _, expression := range []string{"0 0 2 * * *", "not a cron expression"} {
		if err := ValidateCron(expression); err == nil {
			t.Errorf("ValidateCron(%q) succeeded, want error", expression)
		}
	}
}

func TestNormalizeStoredCronMigratesZeroSecondsExpression(t *testing.T) {
	if got := normalizeStoredCron("0 0 2 * * *"); got != "0 2 * * *" {
		t.Fatalf("normalized cron = %q", got)
	}
	if got := normalizeStoredCron("30 0 2 * * *"); got != "30 0 2 * * *" {
		t.Fatalf("non-zero seconds cron = %q", got)
	}
}

func TestSchedulerRegistersAndRemovesCronJob(t *testing.T) {
	scheduler := cron.NewScheduler(time.UTC)
	job, err := scheduler.Add("* * * * *", func() {})
	if err != nil {
		t.Fatal(err)
	}
	nextJob, nextRun := scheduler.NextRun()
	if nextJob != job || nextRun.IsZero() {
		t.Fatalf("next run = (%p, %v), want registered job", nextJob, nextRun)
	}
	if !scheduler.Remove(job) {
		t.Fatal("Remove returned false")
	}
	if nextJob, _ := scheduler.NextRun(); nextJob != nil {
		t.Fatal("job remained scheduled after removal")
	}
}
