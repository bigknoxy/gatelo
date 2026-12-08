package tracker

import (
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"gatelo/internal/scanner/config"
	"gatelo/internal/scanner/model"
)

var update = flag.Bool("update", false, "rewrite golden files")

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func grp(key string, sev model.Severity, n int) Group {
	return Group{Key: key, Title: "title " + key, Kind: KindRule, EngineID: "e", RuleID: "r" + key, Count: n, Severity: sev}
}

func itm(id, key, state string, bot bool, age int, n int) Item {
	return Item{ID: id, Key: key, State: state, CreatedByBot: bot, Created: t0.Add(time.Duration(age) * time.Hour), Count: n}
}

func cfg(newPer, maxOpen int) config.Tracker {
	return config.Tracker{MaxNewPerRun: newPer, MaxOpen: maxOpen}
}

type planCase struct {
	name     string
	desired  []Group
	existing []Item
	cfg      config.Tracker
}

func planCases() []planCase {
	return []planCase{
		{"empty", nil, nil, cfg(5, 10)},
		{"all_new", []Group{grp("b", model.SeverityMajor, 2), grp("a", model.SeverityMajor, 1), grp("c", model.SeverityCritical, 3)}, nil, cfg(5, 10)},
		{"overflow", []Group{grp("a", model.SeverityMinor, 1), grp("b", model.SeverityBlocker, 1), grp("c", model.SeverityMajor, 1), grp("d", model.SeverityMajor, 4)}, nil, cfg(2, 10)},
		{"max_open", []Group{grp("a", model.SeverityMajor, 1), grp("b", model.SeverityMajor, 1), grp("c", model.SeverityMinor, 1)},
			[]Item{itm("1", "x", StateOpen, true, 0, 1), itm("2", "y", StateOpen, true, 1, 1), itm("3", "z", StateClosed, true, 2, 1)}, cfg(5, 3)},
		{"reopen_and_update", []Group{grp("a", model.SeverityMajor, 4), grp("b", model.SeverityMajor, 1), grp("c", model.SeverityMajor, 2)},
			[]Item{itm("1", "a", StateClosed, true, 0, 4), itm("2", "b", StateOpen, true, 1, 1), itm("3", "c", StateOpen, true, 2, 9)}, cfg(5, 10)},
		{"duplicate_keys", []Group{grp("a", model.SeverityMajor, 3)},
			[]Item{itm("9", "a", StateOpen, true, 5, 3), itm("2", "a", StateOpen, true, 1, 1), itm("3", "a", StateClosed, true, 0, 1)}, cfg(5, 10)},
		{"untrusted_ignored", []Group{grp("a", model.SeverityMajor, 1)},
			[]Item{itm("1", "a", StateOpen, false, 0, 7)}, cfg(5, 10)},
	}
}

func TestPlanGolden(t *testing.T) {
	var all []goldenCase
	for _, c := range planCases() {
		all = append(all, goldenCase{planCase: c})
	}
	all = append(all, closeCases()...)
	for _, c := range all {
		t.Run(c.name, func(t *testing.T) {
			got, err := json.MarshalIndent(PlanWith(c.desired, c.existing, c.cfg, c.complete), "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, '\n')
			path := filepath.Join("testdata", "plan_"+c.name+".json")
			if *update {
				if err := os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(want) != string(got) {
				t.Errorf("golden mismatch %s\n got: %s\nwant: %s", path, got, want)
			}
		})
	}
}

func TestPlanDeterministic(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for _, c := range planCases() {
		want := Plan(c.desired, c.existing, c.cfg)
		for i := 0; i < 100; i++ {
			d := append([]Group(nil), c.desired...)
			e := append([]Item(nil), c.existing...)
			rng.Shuffle(len(d), func(i, j int) { d[i], d[j] = d[j], d[i] })
			rng.Shuffle(len(e), func(i, j int) { e[i], e[j] = e[j], e[i] })
			if got := Plan(d, e, c.cfg); !reflect.DeepEqual(got, want) {
				t.Fatalf("%s: shuffle %d differs:\n%s\nvs\n%s", c.name, i, fmt.Sprint(got), fmt.Sprint(want))
			}
		}
	}
}

func TestPlanNeverCloses(t *testing.T) {
	acts := Plan(nil, []Item{itm("1", "gone", StateOpen, true, 0, 1)}, cfg(5, 10))
	if len(acts) != 0 {
		t.Fatalf("got %v", acts)
	}
}
