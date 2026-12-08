package tracker

import (
	"math/rand"
	"reflect"
	"testing"

	"gatelo/internal/scanner/config"
	"gatelo/internal/scanner/model"
)

type goldenCase struct {
	planCase
	complete CompleteEngines
}

func itmE(id, key, state, engine string, bot bool, age int) Item {
	it := itm(id, key, state, bot, age, 1)
	it.EngineID = engine
	return it
}

func ccfg(maxClose int) config.Tracker {
	return config.Tracker{MaxNewPerRun: 5, MaxOpen: 50, CloseMissing: true, MaxClosePerRun: maxClose}
}

func closeCases() []goldenCase {
	done := CompleteEngines{"e": "1.2.3"}
	return []goldenCase{
		{planCase{name: "close_complete",
			desired:  []Group{grp("a", model.SeverityMajor, 1)},
			existing: []Item{itmE("1", "a", StateOpen, "e", true, 0), itmE("2", "gone", StateOpen, "e", true, 1)},
			cfg:      ccfg(10)}, done},
		{planCase{name: "incomplete_never_closes",
			existing: []Item{itmE("1", "gone", StateOpen, "e", true, 0), itmE("2", "gone2", StateOpen, "other", true, 1)},
			cfg:      ccfg(10)}, CompleteEngines{}},
		{planCase{name: "close_cap",
			existing: []Item{itmE("1", "k3", StateOpen, "e", true, 0), itmE("2", "k1", StateOpen, "e", true, 1),
				itmE("3", "k2", StateOpen, "e", true, 2), itmE("4", "k4", StateOpen, "e", true, 3)},
			cfg: ccfg(2)}, done},
		{planCase{name: "summary_close",
			existing: []Item{itmE("1", SummaryKey, StateOpen, "", true, 0)},
			cfg:      ccfg(10)}, done},
		{planCase{name: "untrusted_never_closed",
			existing: []Item{itmE("1", "gone", StateOpen, "e", false, 0)},
			cfg:      ccfg(10)}, done},
		{planCase{name: "no_engine_marker_never_closed",
			existing: []Item{itmE("1", "gone", StateOpen, "", true, 0)},
			cfg:      ccfg(10)}, done},
		{planCase{name: "close_duplicates_oldest_only",
			existing: []Item{itmE("9", "gone", StateOpen, "e", true, 5), itmE("2", "gone", StateOpen, "e", true, 1)},
			cfg:      ccfg(10)}, done},
		{planCase{name: "close_disabled",
			existing: []Item{itmE("1", "gone", StateOpen, "e", true, 0)},
			cfg:      config.Tracker{MaxNewPerRun: 5, MaxOpen: 50, MaxClosePerRun: 10}}, done},
		{planCase{name: "summary_kept_on_overflow",
			desired:  []Group{grp("a", model.SeverityMajor, 1), grp("b", model.SeverityMajor, 1)},
			existing: []Item{itmE("1", SummaryKey, StateOpen, "", true, 0)},
			cfg:      config.Tracker{MaxNewPerRun: 1, MaxOpen: 50, CloseMissing: true, MaxClosePerRun: 10}}, done},
	}
}

// Two runs: the finding disappears (item closed), then returns (item reopened).
func TestCloseThenReopen(t *testing.T) {
	complete := CompleteEngines{"e": "1.2.3"}
	items := []Item{itmE("1", "a", StateOpen, "e", true, 0)}
	c := ccfg(10)

	// Run 1: no findings, engine complete -> close.
	acts := PlanWith(nil, items, c, complete)
	if len(acts) != 1 || acts[0].Op != OpClose || acts[0].ItemID != "1" {
		t.Fatalf("run1: %+v", acts)
	}
	items[0].State = StateClosed

	// Run 2: finding is back -> reopen, not create.
	acts = PlanWith([]Group{grp("a", model.SeverityMajor, 1)}, items, c, complete)
	if len(acts) != 1 || acts[0].Op != OpReopen || acts[0].ItemID != "1" {
		t.Fatalf("run2: %+v", acts)
	}
	// Run 3 on a closed item with the finding still gone: nothing.
	items[0].State = StateClosed
	if acts = PlanWith(nil, items, c, complete); len(acts) != 0 {
		t.Fatalf("run3: %+v", acts)
	}
}

func TestPlanWithDeterministicAndOnlyCompleteEngines(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	complete := CompleteEngines{"e": "v"}
	ex := []Item{itmE("1", "k1", StateOpen, "e", true, 0), itmE("2", "k2", StateOpen, "x", true, 1), itmE("3", "k3", StateOpen, "e", true, 2)}
	want := PlanWith(nil, ex, ccfg(10), complete)
	for _, a := range want {
		if a.Op != OpClose || a.Key == "k2" {
			t.Fatalf("unexpected %+v", a)
		}
	}
	for i := 0; i < 50; i++ {
		e := append([]Item(nil), ex...)
		rng.Shuffle(len(e), func(i, j int) { e[i], e[j] = e[j], e[i] })
		if got := PlanWith(nil, e, ccfg(10), complete); !reflect.DeepEqual(got, want) {
			t.Fatalf("nondeterministic")
		}
	}
}

func TestCleanVersion(t *testing.T) {
	for in, want := range map[string]string{"1.2.3": "1.2.3", "": "unknown", "a b\n": "unknown", "-->": "unknown"} {
		if got := cleanVersion(in); got != want {
			t.Errorf("%q -> %q want %q", in, got, want)
		}
	}
}
