package scancmd

import (
	"testing"

	"gatelo/internal/scanner/engines"
)

func TestLaunchCarriesEmbeddedEntryContent(t *testing.T) {
	const name = "launch-embedded-test"
	engines.RegisterEmbeddedEntry(name, "entry.py", []byte("print()\n"))
	p := engines.Provisioned{Version: "1", Dir: "/c/engines/k", EntryName: name, EntrySHA256: "ab",
		Interpreter: "/r/bin/python3", Runtimes: map[string]string{"python": "/r"}}
	exe, o, err := launch(p)
	if err != nil {
		t.Fatal(err)
	}
	if exe != "" || o.Entry != "" || string(o.EntryContent) != "print()\n" || o.EntryFile != "entry.py" ||
		o.InstallDir != p.Dir || o.Interpreter != p.Interpreter {
		t.Fatalf("exe %q options %+v", exe, o)
	}
}

func TestLaunchUnregisteredEmbeddedEntryFails(t *testing.T) {
	p := engines.Provisioned{Dir: "/c/k", EntryName: "nope-not-registered", Interpreter: "/r/p"}
	if _, _, err := launch(p); err == nil {
		t.Fatal("no error")
	}
}
