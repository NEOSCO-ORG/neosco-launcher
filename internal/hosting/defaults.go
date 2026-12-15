package hosting

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/releases"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

var ErrDefaults = errors.New("check the application defaults and their agreement with the release compatibility settings")
var ErrRequiredVariable = errors.New("provide the required application variables or secret grants before deployment")

// ApplicationDefaults can propose values only. It cannot grant secrets, change
// database connections, claim a fixed listener or bypass catalog restrictions.
type ApplicationDefaults struct {
	Schema        int                     `json:"schemaVersion"`
	Path          string                  `json:"path,omitempty"`
	Args          []string                `json:"args,omitempty"`
	WorkingDir    *string                 `json:"workingDir,omitempty"`
	Probe         string                  `json:"probe,omitempty"`
	Health        string                  `json:"health,omitempty"`
	Port          string                  `json:"port,omitempty"`
	Compatibility *releases.Compatibility `json:"compatibility,omitempty"`
	Required      []string                `json:"requiredVariables,omitempty"`
}

func readDefaults(dir string, compatibility releases.Compatibility) (*ApplicationDefaults, error) {
	// Stage accepts regular files and directories only.
	f, err := os.Open(filepath.Join(dir, "neosco-application.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrDefaults
	}
	defer f.Close()
	const maxSize = 64 << 10
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil || len(data) > maxSize {
		return nil, ErrDefaults
	}
	var d ApplicationDefaults
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&d) != nil || decoder.Decode(new(any)) != io.EOF || d.Schema != 1 ||
		d.Compatibility != nil && *d.Compatibility != compatibility ||
		d.Port != "" && d.Port != "{port}" ||
		d.Path != "" && !filepath.IsAbs(d.Path) ||
		d.WorkingDir != nil && *d.WorkingDir != "" && !filepath.IsAbs(*d.WorkingDir) ||
		len(d.Args) > 128 || len(d.Required) > 64 ||
		(d.Probe != "" || d.Health != "") && !state.ValidProbe(d.Probe, d.Health) {
		return nil, ErrDefaults
	}
	for _, arg := range d.Args {
		if strings.ContainsRune(arg, 0) {
			return nil, ErrDefaults
		}
	}
	seen := map[string]bool{}
	for _, name := range d.Required {
		if !state.ValidVariable(name) || seen[name] {
			return nil, ErrDefaults
		}
		seen[name] = true
	}
	return &d, nil
}

func applyDefaults(c *state.Config, d *ApplicationDefaults, fields []string) error {
	seen := map[string]bool{}
	for _, field := range fields {
		if d == nil || seen[field] {
			return ErrDefaults
		}
		seen[field] = true
		switch {
		case field == "path" && d.Path != "":
			c.Path = d.Path
		case field == "args" && len(d.Args) > 0:
			c.Args = d.Args
		case field == "workingDir" && d.WorkingDir != nil:
			c.WorkingDir = *d.WorkingDir
		case field == "readiness" && (d.Probe != "" || d.Health != ""):
			c.Probe = d.Probe
			c.Health = d.Health
		case field == "parallel" && d.Compatibility != nil:
			c.Parallel = d.Compatibility.Parallel
		default:
			return ErrDefaults
		}
	}
	return nil
}
