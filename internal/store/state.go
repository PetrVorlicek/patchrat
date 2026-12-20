package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// State remembers, per profile, what check has already reported.
type State struct {
	Profile   string          `json:"profile"`
	LastCheck time.Time       `json:"last_check"`
	Seen      map[string]bool `json:"seen"` // finding keys reported before
}

func statePath(home, profilePath string) string {
	abs, err := filepath.Abs(profilePath)
	if err != nil {
		abs = profilePath
	}
	sum := sha256.Sum256([]byte(abs))
	return filepath.Join(home, "state", hex.EncodeToString(sum[:6])+".json")
}

// LoadState returns the state for a profile, or an empty one.
func LoadState(home, profilePath string) (State, error) {
	s := State{Profile: profilePath, Seen: map[string]bool{}}
	b, err := os.ReadFile(statePath(home, profilePath))
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, err
	}
	if s.Seen == nil {
		s.Seen = map[string]bool{}
	}
	return s, nil
}

// SaveState writes the state for a profile.
func SaveState(home string, s State) error {
	p := statePath(home, s.Profile)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return os.WriteFile(p, b, 0o644)
}
