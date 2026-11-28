package timezone

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"time"
	_ "time/tzdata"
)

// The embedded catalog is generated from IANA tzdb 2026f zone, link, and territory data.
//
//go:embed data.json
var catalogData []byte

type Zone struct {
	ID            string   `json:"id"`
	Countries     []string `json:"countries"`
	Aliases       []string `json:"aliases"`
	OffsetSeconds int      `json:"offsetSeconds"`
}

type catalogFile struct {
	Zones []struct {
		ID        string   `json:"id"`
		Countries []string `json:"countries"`
	} `json:"zones"`
	Links []struct {
		Name   string `json:"name"`
		Target string `json:"target"`
	} `json:"links"`
}

var (
	loadOnce      sync.Once
	loadErr       error
	canonicalIDs  map[string][]string
	aliasTargets  map[string]string
	aliasesByZone map[string][]string
)

const UTC = "Etc/UTC"

func load() {
	loadOnce.Do(func() {
		var data catalogFile
		if err := json.Unmarshal(catalogData, &data); err != nil {
			loadErr = fmt.Errorf("decode timezone catalog: %w", err)
			return
		}

		canonicalIDs = make(map[string][]string, len(data.Zones))
		aliasTargets = make(map[string]string, len(data.Links))
		for _, zone := range data.Zones {
			canonicalIDs[zone.ID] = append([]string(nil), zone.Countries...)
		}
		for _, link := range data.Links {
			aliasTargets[link.Name] = link.Target
		}

		aliasesByZone = make(map[string][]string, len(data.Zones))
		for alias := range aliasTargets {
			canonical, ok := resolve(alias)
			if !ok {
				loadErr = fmt.Errorf("timezone alias %q does not resolve to a canonical zone", alias)
				return
			}
			aliasesByZone[canonical] = append(aliasesByZone[canonical], alias)
		}
		for canonical := range aliasesByZone {
			sort.Strings(aliasesByZone[canonical])
		}
	})
}

func resolve(name string) (string, bool) {
	seen := make(map[string]struct{})
	for {
		if _, ok := canonicalIDs[name]; ok {
			return name, true
		}
		if _, ok := seen[name]; ok {
			return "", false
		}
		seen[name] = struct{}{}
		target, ok := aliasTargets[name]
		if !ok {
			return "", false
		}
		name = target
	}
}

// Canonical returns the canonical zone ID for an IANA zone or link.
func Canonical(name string) (string, bool) {
	load()
	if loadErr != nil {
		return "", false
	}
	return resolve(name)
}

// Catalog returns canonical zones with country codes, searchable link names,
// and their UTC offsets at the supplied time.
func Catalog(at time.Time) ([]Zone, error) {
	load()
	if loadErr != nil {
		return nil, loadErr
	}

	zones := make([]Zone, 0, len(canonicalIDs))
	for id, countries := range canonicalIDs {
		location, err := time.LoadLocation(id)
		if err != nil {
			return nil, fmt.Errorf("load timezone %q: %w", id, err)
		}
		_, offset := at.In(location).Zone()
		zones = append(zones, Zone{
			ID:            id,
			Countries:     append([]string{}, countries...),
			Aliases:       append([]string{}, aliasesByZone[id]...),
			OffsetSeconds: offset,
		})
	}
	sort.Slice(zones, func(i, j int) bool {
		if zones[i].OffsetSeconds != zones[j].OffsetSeconds {
			return zones[i].OffsetSeconds < zones[j].OffsetSeconds
		}
		return zones[i].ID < zones[j].ID
	})
	return zones, nil
}
