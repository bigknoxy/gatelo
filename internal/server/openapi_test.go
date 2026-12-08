package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"gatelo/internal/version"
)

type openAPI struct {
	Paths map[string]map[string]struct {
		Responses map[string]yaml.Node `yaml:"responses"`
	} `yaml:"paths"`
	Components struct {
		Schemas map[string]struct {
			Required   []string       `yaml:"required"`
			Properties map[string]any `yaml:"properties"`
		} `yaml:"schemas"`
	} `yaml:"components"`
}

func loadSpec(t *testing.T) openAPI {
	t.Helper()
	b, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec openAPI
	if err := yaml.Unmarshal(b, &spec); err != nil {
		t.Fatal(err)
	}
	return spec
}

var httpMethods = map[string]bool{"get": true, "put": true, "post": true, "delete": true, "patch": true, "head": true, "options": true}

func TestOpenAPIPathsAreServed(t *testing.T) {
	spec := loadSpec(t)
	if len(spec.Paths) == 0 {
		t.Fatal("no paths in spec")
	}
	param := regexp.MustCompile(`\{[^}]+\}`)
	for p, ops := range spec.Paths {
		for method, op := range ops {
			if !httpMethods[method] {
				continue
			}
			url := param.ReplaceAllString(p, "x")
			down := p == "/readyz" // exercise the documented 503 too
			for _, failing := range []bool{false, down} {
				var pinger Pinger = fakePinger{}
				if failing {
					pinger = fakePinger{err: http.ErrAbortHandler}
				}
				rec := httptest.NewRecorder()
				NewHandler(pinger, testUI()).ServeHTTP(rec, httptest.NewRequest(strings.ToUpper(method), url, nil))
				if rec.Code == http.StatusNotFound || rec.Code == http.StatusMethodNotAllowed {
					t.Errorf("%s %s documented but not served (%d)", method, p, rec.Code)
				}
				if _, ok := op.Responses[strconv.Itoa(rec.Code)]; !ok {
					t.Errorf("%s %s returned %d which is not documented", method, p, rec.Code)
				}
			}
		}
	}
}

func TestOpenAPIDocumentsErrors(t *testing.T) {
	spec := loadSpec(t)
	if _, ok := spec.Components.Schemas["Error"]; !ok {
		t.Fatal("Error schema missing")
	}
	for p, ops := range spec.Paths {
		for method, op := range ops {
			if !httpMethods[method] {
				continue
			}
			// Every documented path rejects other methods with a JSON 405.
			if _, ok := op.Responses["405"]; !ok {
				t.Errorf("%s %s does not document 405", method, p)
			}
			rec := httptest.NewRecorder()
			NewHandler(fakePinger{}, testUI()).ServeHTTP(rec, httptest.NewRequest("DELETE", p, nil))
			if rec.Code != 405 || rec.Header().Get("Allow") == "" {
				t.Errorf("DELETE %s = %d Allow=%q", p, rec.Code, rec.Header().Get("Allow"))
			}
		}
	}
	if _, ok := spec.Paths["/readyz"]["get"].Responses["503"]; !ok {
		t.Error("/readyz must document 503")
	}
	// The generic 404 is documented as a reusable response.
	raw, _ := os.ReadFile("../../api/openapi.yaml")
	if !strings.Contains(string(raw), "NotFound:") {
		t.Error("components.responses.NotFound missing")
	}
}

func TestOpenAPIVersionSchemaMatchesResponse(t *testing.T) {
	spec := loadSpec(t)
	schema, ok := spec.Components.Schemas["Version"]
	if !ok {
		t.Fatal("Version schema missing")
	}
	rec := httptest.NewRecorder()
	NewHandler(fakePinger{}, nil).ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/version", nil))
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	keys := func(m map[string]any) []string {
		var k []string
		for key := range m {
			k = append(k, key)
		}
		sort.Strings(k)
		return k
	}
	req := append([]string(nil), schema.Required...)
	sort.Strings(req)
	if strings.Join(req, ",") != strings.Join(keys(got), ",") {
		t.Errorf("documented required fields %v != response fields %v", req, keys(got))
	}
	if strings.Join(keys(schema.Properties), ",") != strings.Join(keys(got), ",") {
		t.Errorf("documented properties %v != response fields %v", keys(schema.Properties), keys(got))
	}
	_ = version.Get()
}
