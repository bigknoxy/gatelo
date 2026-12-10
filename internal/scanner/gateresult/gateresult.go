// Package gateresult is the gate result file that "gatelo scan --result"
// writes and "gatelo decorate" reads. It has no network dependencies, so the
// scan command can use it.
package gateresult

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"

	"gatelo/internal/scanner/gate"
)

// Schema is the version of the file format.
const Schema = 1

// MaxBytes is the largest file that is written or read.
const MaxBytes = 1 << 20

// Result is the content of the file.
type Result struct {
	Schema     int         `json:"schema"`
	Status     string      `json:"status"` // "passed" or "failed"
	Conditions []Condition `json:"conditions"`
	HeadSHA    string      `json:"head_sha,omitempty"`
	Version    string      `json:"gatelo_version"`
	Counts     Counts      `json:"counts"`
}

// Condition is the outcome of one gate condition.
type Condition struct {
	Metric      string  `json:"metric"`
	MinSeverity string  `json:"min_severity,omitempty"`
	Op          string  `json:"op"`
	Threshold   float64 `json:"threshold"`
	Value       float64 `json:"value"`
	Status      string  `json:"status"` // "ok", "failed" or "no_data"
	Detail      string  `json:"detail"`
}

// Counts are totals over the merged findings.
type Counts struct {
	Findings    int `json:"findings"`
	NewFindings int `json:"new_findings"`
	Suppressed  int `json:"suppressed"`
}

var shaRe = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

func (r Result) validate() error {
	if r.Schema != Schema {
		return fmt.Errorf("unsupported schema %d (want %d)", r.Schema, Schema)
	}
	if r.Status != gate.Passed && r.Status != gate.Failed {
		return errors.New(`status must be "passed" or "failed"`)
	}
	for _, c := range r.Conditions {
		switch c.Status {
		case gate.StatusOK, gate.StatusNoData:
		case gate.StatusFailed:
			if r.Status != gate.Failed {
				return errors.New("a condition failed but the status is not failed")
			}
		default:
			return errors.New(`condition status must be "ok", "failed" or "no_data"`)
		}
	}
	if r.HeadSHA != "" && !shaRe.MatchString(r.HeadSHA) {
		return errors.New("head_sha is not a commit id")
	}
	return nil
}

// Encode writes r to w.
func Encode(w io.Writer, r Result) error {
	if err := r.validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if len(b) >= MaxBytes {
		return errors.New("gate result is too large")
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// Decode reads one result. The input is untrusted: unknown fields, extra data
// and files over MaxBytes are rejected.
func Decode(rd io.Reader) (Result, error) {
	var r Result
	data, err := io.ReadAll(io.LimitReader(rd, MaxBytes+1))
	if err != nil {
		return Result{}, err
	}
	if len(data) > MaxBytes {
		return Result{}, errors.New("gate result is too large")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return Result{}, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Result{}, errors.New("data after the gate result")
	}
	if err := r.validate(); err != nil {
		return Result{}, err
	}
	return r, nil
}
