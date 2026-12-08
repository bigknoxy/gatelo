// Package server wires configuration, HTTP handlers and the UI.
package server

import (
	"errors"
	"os"
)

// Config is the server configuration, read from the environment.
type Config struct {
	Listen      string
	DatabaseURL string
}

// LoadConfig reads GATELO_LISTEN (default :8080) and GATELO_DATABASE_URL (required).
func LoadConfig(getenv func(string) string) (Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	c := Config{Listen: getenv("GATELO_LISTEN"), DatabaseURL: getenv("GATELO_DATABASE_URL")}
	if c.Listen == "" {
		c.Listen = ":8080"
	}
	if c.DatabaseURL == "" {
		return Config{}, errors.New("GATELO_DATABASE_URL is required")
	}
	return c, nil
}
