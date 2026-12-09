package engines

import "testing"

func TestSetAnchorEmptyOnlyForEmbeddedEntry(t *testing.T) {
	wheels := []SetFile{{Dest: "w/a.whl", Unpack: "wheel"}}
	if got := setAnchor(&Artifact{Entry: "tool.py", Files: wheels}); got != "tool.py" {
		t.Fatalf("non-embedded set without a verbatim file: anchor = %q, want the entry", got)
	}
	if got := setAnchor(&Artifact{Entry: EmbeddedPrefix + "tool.py", Files: wheels}); got != "" {
		t.Fatalf("embedded entry: anchor = %q, want empty", got)
	}
	verbatim := []SetFile{{Dest: "run.py", Unpack: UnpackNone}}
	if got := setAnchor(&Artifact{Entry: "run.py", Files: verbatim}); got != "run.py" {
		t.Fatalf("verbatim file anchor = %q", got)
	}
}
