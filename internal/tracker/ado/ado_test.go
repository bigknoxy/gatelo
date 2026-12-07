package ado

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"gatelo/internal/tracker"
)

const bot = "build@example.invalid"

var key1 = strings.Repeat("a", 64)
var key2 = strings.Repeat("b", 64)

type rec struct {
	method, path, ctype, auth string
	body                      []byte
}

type fake struct {
	mu   sync.Mutex
	reqs []rec
	h    func(w http.ResponseWriter, r *http.Request, body []byte)
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.reqs = append(f.reqs, rec{r.Method, r.URL.Path, r.Header.Get("Content-Type"), r.Header.Get("Authorization"), b})
	f.mu.Unlock()
	f.h(w, r, b)
}

func newBackend(t *testing.T, h func(http.ResponseWriter, *http.Request, []byte), mod func(*Config)) (*Backend, *fake) {
	t.Helper()
	f := &fake{h: h}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	cfg := Config{OrgURL: srv.URL + "/org", Project: "proj", Token: "s3cret", BotIdentity: bot,
		AllowInsecureHTTP: true}
	if mod != nil {
		mod(&cfg)
	}
	b, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return b, f
}

func wi(id int, key, tags, state, creator string) map[string]any {
	return map[string]any{"id": id, "rev": id + 100, "fields": map[string]any{
		"System.Title": "t", "System.State": state, "System.Tags": tags,
		"System.Description": "<p>x</p><!-- gatelo-key:" + key + " -->",
		"System.CreatedBy":   map[string]any{"uniqueName": creator, "id": "guid"},
		"System.CreatedDate": "2026-01-02T03:04:05Z",
	}}
}

func TestListFiltersAndMaps(t *testing.T) {
	b, f := newBackend(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		if strings.HasSuffix(r.URL.Path, "/wiql") {
			fmt.Fprint(w, `{"workItems":[{"id":1},{"id":2},{"id":3},{"id":4}]}`)
			return
		}
		bad := wi(3, key1, "gatelo; gatelo-key:"+key2, "New", bot) // mismatch
		nomark := wi(4, key1, "gatelo; gatelo-key:"+key1, "New", bot)
		nomark["fields"].(map[string]any)["System.Description"] = "none"
		json.NewEncoder(w).Encode(map[string]any{"value": []any{
			wi(1, key1, "gatelo; gatelo-key:"+key1, "Closed", bot),
			wi(2, key2, "other;  gatelo-key:"+key2, "Active", "someone@example.invalid"),
			bad, nomark}})
	}, nil)
	items, err := b.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("items = %+v", items)
	}
	if items[0].ID != "1" || items[0].Key != key1 || items[0].State != tracker.StateClosed || !items[0].CreatedByBot {
		t.Errorf("item0 %+v", items[0])
	}
	if items[1].State != tracker.StateOpen || items[1].CreatedByBot || items[1].Created.IsZero() {
		t.Errorf("item1 %+v", items[1])
	}
	var q struct{ Query string }
	json.Unmarshal(f.reqs[0].body, &q)
	want := "SELECT [System.Id] FROM WorkItems WHERE [System.TeamProject] = @project AND [System.Tags] CONTAINS 'gatelo'"
	if q.Query != want {
		t.Errorf("query = %q", q.Query)
	}
	if f.reqs[0].auth != "Bearer s3cret" || f.reqs[0].path != "/org/proj/_apis/wit/wiql" {
		t.Errorf("req0 %+v", f.reqs[0])
	}
}

func TestWIQLQuoting(t *testing.T) {
	if wiqlQuote("a'b") != "a''b" {
		t.Fatal("quote")
	}
	if _, err := New(Config{OrgURL: "https://dev.azure.com/o", Project: "p", BotIdentity: "b", Tags: []string{"x' OR 1=1"}}); err == nil {
		t.Fatal("bad tag accepted")
	}
}

func TestBatching(t *testing.T) {
	var sizes []int
	b, f := newBackend(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		if strings.HasSuffix(r.URL.Path, "/wiql") {
			var ids []map[string]int
			for i := 1; i <= 450; i++ {
				ids = append(ids, map[string]int{"id": i})
			}
			json.NewEncoder(w).Encode(map[string]any{"workItems": ids})
			return
		}
		var req struct {
			IDs    []int
			Fields []string
		}
		json.Unmarshal(body, &req)
		sizes = append(sizes, len(req.IDs))
		fmt.Fprint(w, `{"value":[]}`)
	}, nil)
	if _, err := b.List(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(sizes) != "[200 200 50]" || len(f.reqs) != 4 {
		t.Errorf("sizes %v reqs %d", sizes, len(f.reqs))
	}
}

func TestCreatePatchDocument(t *testing.T) {
	b, f := newBackend(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		fmt.Fprint(w, `{"id":77,"rev":1}`)
	}, func(c *Config) { c.AreaPath = `proj\area`; c.Tags = []string{"gatelo", "extra"} })
	id, err := b.Create(context.Background(), key1, "T", "<p>B</p>")
	if err != nil || id != "77" {
		t.Fatal(id, err)
	}
	r := f.reqs[0]
	if r.method != "POST" || r.path != "/org/proj/_apis/wit/workitems/$Bug" || r.ctype != "application/json-patch+json" {
		t.Errorf("%+v", r)
	}
	var ops []patchOp
	json.Unmarshal(r.body, &ops)
	got := map[string]any{}
	for _, o := range ops {
		if o.Op != "add" {
			t.Errorf("op %v", o)
		}
		got[o.Path] = o.Value
	}
	if got["/fields/System.Tags"] != "gatelo; extra; gatelo-key:"+key1 || got["/fields/System.AreaPath"] != `proj\area` ||
		got["/fields/System.Title"] != "T" || got["/fields/System.Description"] != "<p>B</p>" {
		t.Errorf("%v", got)
	}
}

func TestUpdateAndReopen(t *testing.T) {
	b, f := newBackend(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/wiql"):
			fmt.Fprint(w, `{"workItems":[{"id":5}]}`)
		case strings.HasSuffix(r.URL.Path, "/workitemsbatch"):
			json.NewEncoder(w).Encode(map[string]any{"value": []any{wi(5, key1, "gatelo; gatelo-key:"+key1, "Closed", bot)}})
		case r.Method == "GET":
			fmt.Fprint(w, `{"id":9,"rev":42}`)
		default:
			fmt.Fprint(w, `{"id":5,"rev":200}`)
		}
	}, nil)
	ctx := context.Background()
	if _, err := b.List(ctx); err != nil {
		t.Fatal(err)
	}
	if err := b.Reopen(ctx, "5", "T", "B"); err != nil {
		t.Fatal(err)
	}
	r := f.reqs[2]
	if r.method != "PATCH" || r.path != "/org/proj/_apis/wit/workitems/5" || r.ctype != "application/json-patch+json" {
		t.Errorf("%+v", r)
	}
	var ops []patchOp
	json.Unmarshal(r.body, &ops)
	if len(ops) != 4 || ops[0].Op != "test" || ops[0].Path != "/rev" || ops[0].Value != float64(105) ||
		ops[3].Path != "/fields/System.State" || ops[3].Value != "New" {
		t.Errorf("%+v", ops)
	}
	// rev cache refreshed from the PATCH response
	if err := b.Update(ctx, "5", "T", "B"); err != nil {
		t.Fatal(err)
	}
	json.Unmarshal(f.reqs[3].body, &ops)
	if len(ops) != 3 || ops[0].Value != float64(200) {
		t.Errorf("%+v", ops)
	}
	// unknown id: GET first
	if err := b.Update(ctx, "9", "T", "B"); err != nil {
		t.Fatal(err)
	}
	if f.reqs[4].method != "GET" || f.reqs[5].method != "PATCH" {
		t.Errorf("%+v", f.reqs[4:])
	}
	json.Unmarshal(f.reqs[5].body, &ops)
	if ops[0].Value != float64(42) {
		t.Errorf("%+v", ops)
	}
}

func TestConflict(t *testing.T) {
	for _, code := range []int{412, 409} {
		b, _ := newBackend(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
			if r.Method == "GET" {
				fmt.Fprint(w, `{"id":1,"rev":3}`)
				return
			}
			w.WriteHeader(code)
		}, nil)
		err := b.Update(context.Background(), "1", "t", "b")
		var ce *ConflictError
		if !errors.As(err, &ce) || ce.ID != "1" {
			t.Errorf("%d: %v", code, err)
		}
	}
}

func TestRetryAfterThenSuccess(t *testing.T) {
	n := 0
	b, _ := newBackend(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		n++
		if n == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(429)
			return
		}
		fmt.Fprint(w, `{"workItems":[]}`)
	}, nil)
	if _, err := b.List(context.Background()); err != nil || n != 2 {
		t.Fatal(err, n)
	}
}

func TestUnauthorizedNoToken(t *testing.T) {
	b, _ := newBackend(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		w.WriteHeader(401)
		io.WriteString(w, "bad token s3cret")
	}, nil)
	_, err := b.List(context.Background())
	if err == nil || strings.Contains(err.Error(), "s3cret") || !strings.Contains(err.Error(), strconv.Itoa(401)) {
		t.Fatalf("err = %v", err)
	}
}

func TestNewValidation(t *testing.T) {
	for _, c := range []Config{
		{OrgURL: "http://x/o", Project: "p", BotIdentity: "b"},
		{OrgURL: "https://dev.azure.com/o", BotIdentity: "b"},
		{OrgURL: "https://dev.azure.com/o", Project: "p"},
	} {
		if _, err := New(c); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}

func TestEngineTagAndMarker(t *testing.T) {
	b, f := newBackend(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/wiql"):
			fmt.Fprint(w, `{"workItems":[{"id":1},{"id":2},{"id":3}]}`)
		case strings.HasSuffix(r.URL.Path, "/workitemsbatch"):
			ok := wi(1, key1, "gatelo; gatelo-key:"+key1+"; gatelo-engine:semgrep", "Active", bot)
			ok["fields"].(map[string]any)["System.Description"] = "x<!-- gatelo-key:" + key1 + " -->\n<!-- gatelo-engine:semgrep -->"
			notag := wi(2, key2, "gatelo; gatelo-key:"+key2, "Active", bot)
			notag["fields"].(map[string]any)["System.Description"] = "x<!-- gatelo-key:" + key2 + " -->\n<!-- gatelo-engine:semgrep -->"
			nomark := wi(3, key1, "gatelo; gatelo-key:"+key1+"; gatelo-engine:semgrep", "Active", bot)
			json.NewEncoder(w).Encode(map[string]any{"value": []any{ok, notag, nomark}})
		default:
			fmt.Fprint(w, `{"id":77,"rev":1}`)
		}
	}, nil)
	ctx := context.Background()
	items, err := b.List(ctx)
	if err != nil || len(items) != 3 {
		t.Fatal(items, err)
	}
	if items[0].EngineID != "semgrep" || items[1].EngineID != "" || items[2].EngineID != "" {
		t.Errorf("engines %+v", items)
	}
	n := len(f.reqs)
	if _, err := b.Create(ctx, key1, "T", "<p>B</p>\n<!-- gatelo-engine:semgrep -->"); err != nil {
		t.Fatal(err)
	}
	var ops []patchOp
	json.Unmarshal(f.reqs[n].body, &ops)
	found := false
	for _, o := range ops {
		if o.Path == "/fields/System.Tags" && strings.Contains(o.Value.(string), "gatelo-engine:semgrep") {
			found = true
		}
	}
	if !found {
		t.Errorf("engine tag missing: %+v", ops)
	}
}

func TestClose(t *testing.T) {
	b, f := newBackend(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		if r.Method == "GET" {
			fmt.Fprint(w, `{"id":5,"rev":42}`)
			return
		}
		fmt.Fprint(w, `{"id":5,"rev":43}`)
	}, nil)
	ctx := context.Background()
	if err := b.Close(ctx, "5", "", "B"); err != nil {
		t.Fatal(err)
	}
	var ops []patchOp
	json.Unmarshal(f.reqs[1].body, &ops)
	if f.reqs[1].method != "PATCH" || len(ops) != 3 || ops[0].Op != "test" || ops[0].Path != "/rev" || ops[0].Value != float64(42) {
		t.Fatalf("%+v %+v", f.reqs[1], ops)
	}
	var state any
	for _, o := range ops {
		if o.Path == "/fields/System.Title" {
			t.Errorf("empty title must be skipped: %+v", ops)
		}
		if o.Path == "/fields/System.State" {
			state = o.Value
		}
	}
	if state != "Closed" {
		t.Errorf("state %v", state)
	}
	if err := b.Close(ctx, "x", "", "B"); err == nil {
		t.Error("invalid id accepted")
	}

	// custom close state
	b2, f2 := newBackend(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		fmt.Fprint(w, `{"id":5,"rev":1}`)
	}, func(c *Config) { c.CloseState = "Done" })
	if err := b2.Close(ctx, "5", "T", "B"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(f2.reqs[len(f2.reqs)-1].body), `"Done"`) {
		t.Errorf("%s", f2.reqs[len(f2.reqs)-1].body)
	}
}

func TestCloseErrors(t *testing.T) {
	for _, code := range []int{412, 409} {
		b, _ := newBackend(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
			if r.Method == "GET" {
				fmt.Fprint(w, `{"id":1,"rev":3}`)
				return
			}
			w.WriteHeader(code)
		}, nil)
		err := b.Close(context.Background(), "1", "", "b")
		var ce *ConflictError
		if !errors.As(err, &ce) {
			t.Errorf("%d: %v", code, err)
		}
	}
	b, _ := newBackend(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		w.WriteHeader(500)
	}, nil)
	if err := b.Close(context.Background(), "1", "", "b"); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("err %v", err)
	}
}
