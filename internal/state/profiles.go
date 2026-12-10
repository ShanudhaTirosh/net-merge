package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"net-merge/internal/xray"
)

const profilesVersion = 1

// Modes say how the adapters reach the internet.
const (
	ModeDirect = "direct" // every adapter on its own, as net-merge always did (default)
	ModeTunnel = "tunnel" // every adapter through its own Xray instance; nothing leaves directly
	ModeMixed  = "mixed"  // adapters with a profile are tunnelled, the others go direct
)

// Assignment says which profile an adapter's flows are tunnelled through.
type Assignment struct {
	Profile string `json:"profile"`
	// Instances is how many Xray instances to run for this adapter (default 1). More than one is for
	// networks that throttle each connection: flows spread over the instances.
	Instances int `json:"instances,omitempty"`
}

// Profiles is everything profiles.json holds. It contains secrets (ids, keys), so it is written
// readable by the owner only.
type Profiles struct {
	Mode           string                `json:"mode,omitempty"`
	DefaultProfile string                `json:"default_profile,omitempty"` // for adapters with no entry in Assignments
	Profiles       []xray.Profile        `json:"profiles"`
	Assignments    map[string]Assignment `json:"assignments,omitempty"` // adapter name -> assignment
}

type profilesFile struct {
	Version int `json:"version"`
	Profiles
}

// ProfilesPath is where profiles.json lives: next to settings.json.
func ProfilesPath(dir string) string { return filepath.Join(limitsDir(dir), "profiles.json") }

// LoadProfiles reads profiles.json. A missing file means no profiles and direct mode, not an error.
func LoadProfiles(dir string) (Profiles, error) {
	b, err := os.ReadFile(ProfilesPath(dir))
	if errors.Is(err, os.ErrNotExist) {
		return Profiles{}, nil
	}
	if err != nil {
		return Profiles{}, err
	}
	var f profilesFile
	if err := json.Unmarshal(b, &f); err != nil {
		// Say where it is wrong, never what it holds: the file contains secrets.
		why := "not valid JSON"
		var se *json.SyntaxError
		var te *json.UnmarshalTypeError
		switch {
		case errors.As(err, &se):
			why = fmt.Sprintf("syntax error at byte %d", se.Offset)
		case errors.As(err, &te):
			why = fmt.Sprintf("wrong type for field %q", te.Field)
		}
		return Profiles{}, fmt.Errorf("%s is damaged: %s", ProfilesPath(dir), why)
	}
	if f.Version > profilesVersion {
		return Profiles{}, fmt.Errorf("%s was written by a newer net-merge (version %d)", ProfilesPath(dir), f.Version)
	}
	return f.Profiles, nil
}

// SaveProfiles writes profiles.json atomically (a crash cannot leave half a file) and readable by
// the owner only.
func SaveProfiles(dir string, p Profiles) error {
	if err := os.MkdirAll(limitsDir(dir), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(profilesFile{Version: profilesVersion, Profiles: p}, "", "  ")
	if err != nil {
		return err
	}
	tmp := ProfilesPath(dir) + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return replaceFile(tmp, ProfilesPath(dir))
}

// Get returns the profile with the given id.
func (p *Profiles) Get(id string) (xray.Profile, bool) {
	for _, pr := range p.Profiles {
		if pr.ID == id {
			return pr, true
		}
	}
	return xray.Profile{}, false
}

// Add validates and stores a profile, giving it an id if it has none. It returns the id.
func (p *Profiles) Add(pr xray.Profile) (string, error) {
	if err := pr.Validate(); err != nil {
		return "", err
	}
	if pr.ID == "" {
		for {
			pr.ID = xray.NewID()
			if _, taken := p.Get(pr.ID); !taken {
				break
			}
		}
	} else if _, taken := p.Get(pr.ID); taken {
		return "", fmt.Errorf("a profile with id %s already exists", pr.ID)
	}
	p.Profiles = append(p.Profiles, pr)
	return pr.ID, nil
}

// Update replaces the profile that has the same id, for example after its certificate was pinned.
func (p *Profiles) Update(pr xray.Profile) error {
	if err := pr.Validate(); err != nil {
		return err
	}
	for i := range p.Profiles {
		if p.Profiles[i].ID == pr.ID {
			p.Profiles[i] = pr
			return nil
		}
	}
	return fmt.Errorf("no profile with id %s", pr.ID)
}

// Remove deletes a profile and every assignment that pointed to it.
func (p *Profiles) Remove(id string) bool {
	found := false
	kept := p.Profiles[:0]
	for _, pr := range p.Profiles {
		if pr.ID == id {
			found = true
			continue
		}
		kept = append(kept, pr)
	}
	p.Profiles = kept
	for name, a := range p.Assignments {
		if a.Profile == id {
			delete(p.Assignments, name)
		}
	}
	if p.DefaultProfile == id {
		p.DefaultProfile = ""
	}
	return found
}

// Assign makes adapter's flows go through profile id with the given number of instances.
func (p *Profiles) Assign(adapter, id string, instances int) error {
	if _, ok := p.Get(id); !ok {
		return fmt.Errorf("no profile with id %s", id)
	}
	if instances < 0 || instances > 16 {
		return fmt.Errorf("instances must be between 1 and 16, got %d", instances)
	}
	if p.Assignments == nil {
		p.Assignments = map[string]Assignment{}
	}
	p.Assignments[adapter] = Assignment{Profile: id, Instances: instances}
	return nil
}

// For returns the profile an adapter is tunnelled through and how many instances to run, or ok
// false if the adapter goes direct. An explicit assignment wins over the default profile.
func (p *Profiles) For(adapter string) (pr xray.Profile, instances int, ok bool) {
	switch p.Mode {
	case ModeTunnel, ModeMixed:
	default:
		return xray.Profile{}, 0, false
	}
	id, n := p.DefaultProfile, 1
	if a, has := p.Assignments[adapter]; has {
		id = a.Profile
		if a.Instances > 0 {
			n = a.Instances
		}
	}
	if id == "" {
		return xray.Profile{}, 0, false
	}
	pr, ok = p.Get(id)
	return pr, n, ok
}
