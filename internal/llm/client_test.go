package llm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testKey = "k-canary-" + "0123456789abcdef"

type seen struct {
	path, query, apiKey, auth, body string
}

func fake(t *testing.T, reply string, got *[]seen) *httptest.Server {
	t.Helper()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		*got = append(*got, seen{r.URL.Path, r.URL.RawQuery, r.Header.Get("api-key"), r.Header.Get("Authorization"), string(b)})
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, reply)
	}))
	t.Cleanup(s.Close)
	return s
}

const okReply = `{"model":"gpt-x","choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"hello"}}],"usage":{"prompt_tokens":10,"completion_tokens":2}}`

func cfgFor(s *httptest.Server, style string) Config {
	return Config{Endpoint: s.URL, Style: style, Deployment: "dep1", APIVersion: "2024-10-21", Key: testKey,
		MaxRequests: 2, MaxPromptTokens: 100, MaxCompletionTokens: 50, Timeout: 5 * time.Second, Transport: s.Client().Transport}
}

func TestAzureStyle(t *testing.T) {
	var got []seen
	s := fake(t, okReply, &got)
	c, err := New(cfgFor(s, StyleAzure))
	if err != nil {
		t.Fatal(err)
	}
	r, err := c.Complete(context.Background(), "sys", "usr")
	if err != nil || r.Content != "hello" || r.Usage.TotalTokens != 12 || r.Model != "gpt-x" || len(r.PromptSHA256) != 64 || len(r.ResponseSHA256) != 64 {
		t.Fatalf("%v %+v", err, r)
	}
	g := got[0]
	if g.path != "/openai/deployments/dep1/chat/completions" || g.query != "api-version=2024-10-21" || g.apiKey != testKey || g.auth != "" {
		t.Fatalf("%+v", g)
	}
	if !strings.Contains(g.body, `"temperature":0`) || strings.Contains(g.body, testKey) {
		t.Fatalf("body %s", g.body)
	}
}

func TestOpenAIStyle(t *testing.T) {
	var got []seen
	s := fake(t, okReply, &got)
	c, err := New(cfgFor(s, StyleOpenAI))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Complete(context.Background(), "sys", "usr"); err != nil {
		t.Fatal(err)
	}
	g := got[0]
	if g.path != "/v1/chat/completions" || g.auth != "Bearer "+testKey || g.apiKey != "" || !strings.Contains(g.body, `"model":"dep1"`) {
		t.Fatalf("%+v", g)
	}
}

func TestHTTPEndpointRefused(t *testing.T) {
	var hits int32
	s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { atomic.AddInt32(&hits, 1) }))
	defer s.Close()
	cfg := Config{Endpoint: s.URL, Style: StyleOpenAI, Deployment: "m", Key: testKey, MaxRequests: 1, MaxPromptTokens: 10, MaxCompletionTokens: 10}
	if _, err := New(cfg); err == nil {
		t.Fatal("http endpoint accepted")
	}
	for _, bad := range []string{"https://u:p@h.example", "https://h.example/x", "https://h.example?a=1", "ftp://h.example", ""} {
		cfg.Endpoint = bad
		if _, err := New(cfg); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if atomic.LoadInt32(&hits) != 0 {
		t.Fatal("request sent")
	}
}

func TestRedirectOffHostRefused(t *testing.T) {
	var other int32
	b := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&other, 1)
		w.Write([]byte(okReply))
	}))
	defer b.Close()
	a := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, b.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer a.Close()
	c, err := New(cfgFor(a, StyleAzure))
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Complete(context.Background(), "s", "u")
	if err == nil || atomic.LoadInt32(&other) != 0 {
		t.Fatalf("err %v, redirect target hit %d times", err, other)
	}
	if strings.Contains(err.Error(), testKey) {
		t.Fatal("key in error")
	}
}

func TestCapsAreHardErrors(t *testing.T) {
	var got []seen
	s := fake(t, okReply, &got)
	c, _ := New(cfgFor(s, StyleAzure))
	if _, err := c.Complete(context.Background(), strings.Repeat("a", 500), "u"); !errors.Is(err, ErrPromptTooLarge) || len(got) != 0 {
		t.Fatalf("prompt cap: %v sent=%d", err, len(got))
	}
	for i := 0; i < 2; i++ {
		if _, err := c.Complete(context.Background(), "s", "u"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.Complete(context.Background(), "s", "u"); !errors.Is(err, ErrRequestCap) || len(got) != 2 {
		t.Fatalf("request cap: %v sent=%d", err, len(got))
	}
}

func TestCompletionCap(t *testing.T) {
	for name, reply := range map[string]string{
		"length":     `{"choices":[{"finish_reason":"length","message":{"content":"cut"}}],"usage":{"completion_tokens":5}}`,
		"usage over": `{"choices":[{"finish_reason":"stop","message":{"content":"x"}}],"usage":{"completion_tokens":51}}`,
	} {
		var got []seen
		s := fake(t, reply, &got)
		c, _ := New(cfgFor(s, StyleAzure))
		r, err := c.Complete(context.Background(), "s", "u")
		if !errors.Is(err, ErrCompletionCap) || r.Content != "" {
			t.Errorf("%s: %v %q", name, err, r.Content)
		}
	}
}

func TestBadStatusAndKeyNotInErrors(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		io.WriteString(w, "echo "+r.Header.Get("api-key"))
	}))
	defer s.Close()
	c, _ := New(cfgFor(s, StyleAzure))
	_, err := c.Complete(context.Background(), "s", "u")
	if err == nil || strings.Contains(err.Error(), testKey) {
		t.Fatalf("%v", err)
	}
}

// fakeAWS is split so the source holds no AWS-key-shaped literal.
const fakeAWS = "AKIA" + "ABCDEFGHIJKLMNOP"

func TestRedact(t *testing.T) {
	in := "a = 1\napi_key = \"abcdEFGH12345678\"\npw: hunter2secret\nurl = \"https://bob:s3cretpw@host.example/x\"\n" +
		"k = " + fakeAWS + "\nblob = Zm9vYmFyQmF6UXV4MTIzNDU2Nzg5MEFCQ0RFRg\n-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\nenvv = literal-env-secret-77\nx = compute_something_long_function_name\n"
	out, n := Redact(in, "literal-env-secret-77")
	for _, bad := range []string{"abcdEFGH12345678", "hunter2secret", "s3cretpw", fakeAWS, "Zm9vYmFyQmF6UXV4MTIzNDU2Nzg5MEFCQ0RFRg", "MIIE", "literal-env-secret-77"} {
		if strings.Contains(out, bad) {
			t.Errorf("%q survived:\n%s", bad, out)
		}
	}
	if !strings.Contains(out, "compute_something_long_function_name") || !strings.Contains(out, "a = 1") || n < 7 {
		t.Errorf("over-redacted or miscounted (%d):\n%s", n, out)
	}
}

func TestRedirectsAllRefused(t *testing.T) {
	var hits int32
	var leaked int32
	target := func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if r.Header.Get("Authorization") != "" || r.Header.Get("api-key") != "" {
			atomic.AddInt32(&leaked, 1)
		}
		w.Write([]byte(okReply))
	}
	other := httptest.NewTLSServer(http.HandlerFunc(target))
	defer other.Close()
	for name, code := range map[string]int{"same host 307": 307, "other host 302": 302} {
		t.Run(name, func(t *testing.T) {
			var a *httptest.Server
			a = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/landing" {
					target(w, r)
					return
				}
				dst := a.URL + "/landing"
				if code == 302 {
					dst = other.URL + "/landing"
				}
				http.Redirect(w, r, dst, code)
			}))
			defer a.Close()
			for _, style := range []string{StyleAzure, StyleOpenAI} {
				c, err := New(cfgFor(a, style))
				if err != nil {
					t.Fatal(err)
				}
				_, err = c.Complete(context.Background(), "s", "u")
				if err == nil || !strings.Contains(err.Error(), "redirect refused") || !strings.Contains(err.Error(), fmt.Sprint(code)) {
					t.Fatalf("%s: err %v", style, err)
				}
				if strings.Contains(err.Error(), testKey) {
					t.Fatal("key in error")
				}
			}
			if atomic.LoadInt32(&hits) != 0 || atomic.LoadInt32(&leaked) != 0 {
				t.Fatalf("redirect target hit %d, leaked %d", hits, leaked)
			}
		})
	}
}
