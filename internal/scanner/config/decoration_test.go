package config

import (
	"strings"
	"testing"
)

func TestDecorationSecurityDetails(t *testing.T) {
	for _, v := range []string{"show", "count"} {
		c, err := Parse([]byte("version: 1\ndecoration:\n  security_details: " + v + "\n"))
		if err != nil || c.Decoration.SecurityDetails != v {
			t.Errorf("%s: %v, %v", v, c, err)
		}
	}
	c, err := Parse([]byte("version: 1\n"))
	if err != nil || c.Decoration.SecurityDetails != "" || Default().Decoration.SecurityDetails != "" {
		t.Errorf("unset: %v", err)
	}
	for name, yml := range map[string]string{
		"value":       "decoration:\n  security_details: all\n",
		"empty value": "decoration:\n  security_details: \"\"\n",
		"key":         "decoration:\n  secrets: show\n",
	} {
		_, err := Parse([]byte("version: 1\n" + yml))
		if err == nil || !strings.Contains(err.Error(), "se") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
