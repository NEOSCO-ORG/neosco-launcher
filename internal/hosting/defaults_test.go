package hosting

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/releases"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestPackageDefaults(t *testing.T) {
	dir := t.TempDir()
	compatibility := releases.Compatibility{Standalone: true}
	if d, err := readDefaults(dir, compatibility); err != nil || d != nil {
		t.Fatal(d, err)
	}
	for _, invalid := range []string{
		`{"schemaVersion":1,"compatibility":{"standalone":true,"parallel":true}}`,
		`{"schemaVersion":1,"port":"8080"}`,
		`{"schemaVersion":1,"args":"command"}`,
		`{"schemaVersion":1,"workingDir":"../work"}`,
		`{"schemaVersion":1,"requiredVariables":["PORT"]}`,
		`{"schemaVersion":1,"probe":"tcp","health":"/ready"}`,
		`{"schemaVersion":1,"secrets":{}}`,
		`{"schemaVersion":1}{}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, "neosco-application.json"), []byte(invalid), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readDefaults(dir, compatibility); err != ErrDefaults {
			t.Fatal(invalid, err)
		}
	}
	c := state.Config{Path: "existing", Parallel: true, Health: "/ok"}
	d := &ApplicationDefaults{Path: "proposed", Compatibility: &compatibility, Args: []string{"{release}/server.js"}}
	if err := applyDefaults(&c, d, []string{"args", "parallel"}); err != nil || c.Parallel || c.Path != "existing" || c.Health != "/ok" || c.Args[0] != "{release}/server.js" {
		t.Fatal(c, err)
	}
	for _, fields := range [][]string{{"path", "path"}, {"workingDir"}, {"secrets"}} {
		if err := applyDefaults(&c, d, fields); err != ErrDefaults {
			t.Fatal(fields, err)
		}
	}
}
