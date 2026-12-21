// Package notify decides which vulnerabilities produce an e-mail and keeps what was already reported.
package notify

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// State is what earlier notifications reported. It is kept on the VPS between runs.
type State struct {
	// Vulns maps a vulnerability ID to its modules and the fixed version
	// reported for each module ("" while no fixed version was reported).
	Vulns map[string]map[string]string `json:"vulns"`

	// Deprecated lists the deprecated modules that were reported, sorted.
	Deprecated []string `json:"deprecated,omitempty"`
	// Retracted lists the retracted versions that were reported, as
	// module@version, sorted.
	Retracted []string `json:"retracted,omitempty"`

	// GoEnding lists the Go minors, as "go1.26", whose support was reported
	// to end with the next minor, sorted.
	GoEnding []string `json:"go_ending,omitempty"`
	// GoEnded lists the Go minors, as "go1.25", whose end of support was
	// reported, sorted.
	GoEnded []string `json:"go_ended,omitempty"`

	// AlpineEnding lists the Alpine branches, as "3.21", whose support was
	// reported to end within three months, sorted.
	AlpineEnding []string `json:"alpine_ending,omitempty"`
	// AlpineEnded lists the Alpine branches, as "3.20", whose end of support
	// was reported, sorted.
	AlpineEnded []string `json:"alpine_ended,omitempty"`

	// Summary is when the last weekly summary was sent. The zero time means
	// no summary was sent yet. A summary that was asked for by hand does not
	// change it.
	Summary time.Time `json:"summary,omitzero"`
}

// DefaultPath is the state file on the VPS: ops/state.json under
// $XDG_STATE_HOME, or under ~/.local/state when XDG_STATE_HOME is unset or not absolute.
func DefaultPath() (string, error) {
	if dir := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(dir) {
		return filepath.Join(dir, "ops", "state.json"), nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("home directory: %w", err)
	}

	return filepath.Join(home, ".local", "state", "ops", "state.json"), nil
}

// Load reads the state file. A missing file is the first run and returns an
// empty State. A file that cannot be read or is not valid JSON is an error:
// the state is never reset, or every vulnerability would be reported again.
//
// The file must hold exactly one JSON object with the known fields only:
// unknown fields, trailing data and a missing or null "vulns" are errors. The
// only empty state that loads is {"vulns": {}}. The "deprecated",
// "retracted", "go_ending", "go_ended", "alpine_ending" and "alpine_ended"
// fields are optional: a state file without them, as the state of v0.1.0,
// loads as well.
func Load(path string) (State, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return State{Vulns: map[string]map[string]string{}}, nil
		}
		return State{}, fmt.Errorf("read %s: %w", path, err)
	}

	var s State
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return State{}, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return State{}, fmt.Errorf("parse %s: data after the state", path)
	}

	if s.Vulns == nil {
		return State{}, fmt.Errorf("parse %s: no vulns", path)
	}

	return s, nil
}

// Save writes the state file atomically: it writes a temporary file in the
// same directory and renames it, so a crash never leaves a half written file.
// A state without vulns is written as an empty map, so that it loads again.
func Save(path string, s State) error {
	if s.Vulns == nil {
		s.Vulns = map[string]map[string]string{}
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}

	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".state-*.json")
	if err != nil {
		return fmt.Errorf("create temporary file in %s: %w", dir, err)
	}
	name := tmp.Name()

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return fmt.Errorf("write %s: %w", name, err)
	}

	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(name)
		return fmt.Errorf("sync %s: %w", name, err)
	}

	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return fmt.Errorf("close %s: %w", name, err)
	}

	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return fmt.Errorf("rename %s to %s: %w", name, path, err)
	}

	return nil
}
