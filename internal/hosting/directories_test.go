package hosting

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestProcessDirectoriesAndRouteArguments(t *testing.T) {
	root := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db, err := state.Open(filepath.Join(root, "state"), "")
	must(err)
	defer db.Close()
	_, err = db.CreateEnvironment("owner", "lab", "Test")
	must(err)
	h, err := New(db, "example.test")
	must(err)
	exe, err := os.Executable()
	must(err)
	c := state.Config{Path: exe, Kind: "process", Health: "/", Args: []string{"{app}", "{port}", "{environment}", "prefix={basePath}", "{data}", "argument with spaces"}}
	dir := filepath.Join(root, "files with spaces")
	must(os.Mkdir(dir, 0700))
	for _, bad := range []string{"", "relative", root, db.DataDir(), exe, filepath.Join(root, "missing")} {
		c.DataDir = bad
		if h.Configure("owner", "lab", "service", c, true) != ErrDirectory {
			t.Fatal("accepted unsafe or missing data directory")
		}
	}
	c.DataDir = dir
	c.WorkingDir = db.DataDir()
	if h.Configure("owner", "lab", "service", c, true) != ErrDirectory {
		t.Fatal("accepted state directory")
	}
	c.WorkingDir = dir
	must(h.Configure("owner", "lab", "service", c, true))
	list, err := db.Applications("lab")
	must(err)
	a := list[0]
	a.Active = &a.Desired
	must(db.Transition("owner", a, "start"))
	must(h.UpdateRoute("owner", state.Route{Environment: "lab", Alias: "sample"}))
	must(h.UpdateRoute("owner", state.Route{Environment: "lab", App: "service", Alias: "api"}))
	list, err = db.Applications("lab")
	must(err)
	if list[0].SecretRevision == list[0].AppliedRevision {
		t.Fatal("alias change did not mark pending")
	}
	if args := h.arguments(a, "20345", ""); !reflect.DeepEqual(args, []string{"service", "20345", "lab", "prefix=/sample/api/", dir, "argument with spaces"}) {
		t.Fatal("unexpected substitution", args)
	}
	portable, err := db.Export("owner", "lab")
	must(err)
	portable.Key = "clone"
	_, err = db.Import("owner", portable)
	must(err)
	list, err = db.Applications("clone")
	must(err)
	if list[0].Desired.DataDir != "" || list[0].Desired.WorkingDir != "" || list[0].Active != nil {
		t.Fatal("copied host-specific paths")
	}
}
