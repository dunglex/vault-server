package timezone

import (
	"testing"
	"time"
)

func TestCanonicalResolvesLinks(t *testing.T) {
	for input, want := range map[string]string{
		"Asia/Saigon":  "Asia/Ho_Chi_Minh",
		"UTC":          "Etc/UTC",
		"Europe/Paris": "Europe/Paris",
	} {
		got, ok := Canonical(input)
		if !ok || got != want {
			t.Errorf("Canonical(%q) = %q, %t; want %q, true", input, got, ok, want)
		}
	}
	if _, ok := Canonical("Not/A_Zone"); ok {
		t.Fatal("Canonical accepted an unknown timezone")
	}
}

func TestCatalogContainsCanonicalZonesAndSearchableLinks(t *testing.T) {
	zones, err := Catalog(time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if len(zones) < 400 {
		t.Fatalf("catalog contains %d zones; expected full tzdb catalog", len(zones))
	}

	var hoChiMinh *Zone
	for index := range zones {
		if zones[index].Countries == nil || zones[index].Aliases == nil {
			t.Errorf("timezone %q has null country or alias lists", zones[index].ID)
		}
		if index > 0 && zones[index].OffsetSeconds < zones[index-1].OffsetSeconds {
			t.Fatalf("catalog offset order decreases between %s and %s", zones[index-1].ID, zones[index].ID)
		}
		if zones[index].ID == "Asia/Saigon" || zones[index].ID == "UTC" {
			t.Fatalf("link timezone %q is present as a selectable canonical ID", zones[index].ID)
		}
		if zones[index].ID == "Asia/Ho_Chi_Minh" {
			hoChiMinh = &zones[index]
		}
	}
	if hoChiMinh == nil {
		t.Fatal("canonical Ho Chi Minh timezone is missing")
	}
	if hoChiMinh.OffsetSeconds != 7*60*60 {
		t.Errorf("Ho Chi Minh offset = %d, want %d", hoChiMinh.OffsetSeconds, 7*60*60)
	}
	if len(hoChiMinh.Countries) != 1 || hoChiMinh.Countries[0] != "VN" {
		t.Errorf("Ho Chi Minh countries = %v, want [VN]", hoChiMinh.Countries)
	}
	foundSaigon := false
	for _, alias := range hoChiMinh.Aliases {
		if alias == "Asia/Saigon" {
			foundSaigon = true
			break
		}
	}
	if !foundSaigon {
		t.Error("Ho Chi Minh does not expose Asia/Saigon as a search alias")
	}
}
