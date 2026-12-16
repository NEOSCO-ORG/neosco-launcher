//go:build linux

package service

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func systemdTest(t *testing.T, failContains string) (*[]string, string) {
	t.Helper()
	oldRoot, oldExec := systemdRoot, systemdExec
	t.Cleanup(func() { systemdRoot, systemdExec = oldRoot, oldExec })
	root := t.TempDir()
	systemdRoot = root
	var calls []string
	systemdExec = func(name string, args ...string) ([]byte, error) {
		if name != "systemctl" {
			t.Fatalf("unexpected command %s %v", name, args)
		}
		line := strings.Join(args, " ")
		calls = append(calls, line)
		if failContains != "" && strings.Contains(line, failContains) {
			return []byte("synthetic failure"), errors.New("exit status 1")
		}
		if line == "is-active "+systemdUnit {
			return []byte("active\n"), nil
		}
		return []byte("ok\n"), nil
	}
	return &calls, root
}

func TestSystemdInstallStatusUninstall(t *testing.T) {
	calls, root := systemdTest(t, "")
	exe := "/opt/Neosco Launcher/neosco-launcher"
	data := filepath.Join(root, "data")
	if err := os.MkdirAll(data, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(data, "state.db")
	if err := os.WriteFile(marker, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	st, err := Query()
	if err != nil || st.Installed || st.Running || st.Manager != "systemd" || st.Name != Name {
		t.Fatal("initial status", st, err)
	}
	if err := Uninstall(); !errors.Is(err, ErrNotInstalled) {
		t.Fatal("uninstall missing service", err)
	}
	st, err = Install(Options{Executable: exe, DataDir: data})
	if err != nil || !st.Installed || !st.Running || st.Path != systemdPath() {
		t.Fatal("install", st, err)
	}
	unit, err := os.ReadFile(systemdPath())
	if err != nil {
		t.Fatal(err)
	}
	text := string(unit)
	for _, want := range []string{
		`ExecStart="/opt/Neosco Launcher/neosco-launcher" serve --data-dir "` + data + `"`,
		"Environment=NEOSCO_SERVICE_MANAGER=systemd", "KillMode=process", "Restart=on-failure", "WantedBy=multi-user.target",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("unit missing %q:\n%s", want, text)
		}
	}
	if info, err := os.Stat(systemdPath()); err != nil || info.Mode().Perm() != 0644 {
		t.Fatal("unit permissions", info, err)
	}
	if got := strings.Join(*calls, ","); got != "daemon-reload,enable --now "+systemdUnit {
		t.Fatal("install commands", got)
	}
	if _, err = Install(Options{Executable: exe, DataDir: data}); !errors.Is(err, ErrExists) {
		t.Fatal("second install", err)
	}
	st, err = Query()
	if err != nil || !st.Installed || !st.Running || st.Detail != "active" {
		t.Fatal("installed status", st, err)
	}
	for _, tc := range []struct {
		run  func() error
		want string
	}{
		{Start, "start " + systemdUnit},
		{Stop, "stop " + systemdUnit},
		{Restart, "restart " + systemdUnit},
	} {
		if err := tc.run(); err != nil {
			t.Fatal(err)
		}
		if (*calls)[len(*calls)-1] != tc.want {
			t.Fatal("action command", *calls, tc.want)
		}
	}
	if err := Uninstall(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(systemdPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unit file not removed", err)
	}
	if content, err := os.ReadFile(marker); err != nil || string(content) != "preserve" {
		t.Fatal("uninstall removed data", content, err)
	}
	if got := strings.Join((*calls)[len(*calls)-3:], ","); !strings.Contains(got, "disable --now "+systemdUnit) || !strings.Contains(got, "daemon-reload") {
		t.Fatal("uninstall commands", got)
	}
	st, err = Query()
	if err != nil || st.Installed || st.Running {
		t.Fatal("post-uninstall status", st, err)
	}
	if err := Uninstall(); !errors.Is(err, ErrNotInstalled) {
		t.Fatal("second uninstall", err)
	}
}

func TestSystemdInstallRollbackAndEscaping(t *testing.T) {
	calls, root := systemdTest(t, "enable --now")
	exe := "/opt/bin/neosco-launcher"
	data := filepath.Join(root, "data")
	_, err := Install(Options{Executable: exe, DataDir: data})
	if err == nil || !strings.Contains(err.Error(), "synthetic failure") {
		t.Fatal("enable failure not reported", err)
	}
	if _, statErr := os.Stat(systemdPath()); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("failed install left unit behind", statErr)
	}
	if got := strings.Join(*calls, ","); !strings.Contains(got, "daemon-reload,enable --now") || !strings.HasSuffix(got, "daemon-reload") {
		t.Fatal("rollback commands", got)
	}
	if err := Start(); !errors.Is(err, ErrNotInstalled) {
		t.Fatal("start without unit", err)
	}
	escaped := systemdArg("/opt/100%/$HOME/\"quoted\"/bin")
	if !strings.Contains(escaped, "100%%") || !strings.Contains(escaped, "$$HOME") || !strings.Contains(escaped, `\"quoted\"`) {
		t.Fatal("systemd escaping", escaped)
	}
	unit := renderSystemdUnit(Options{Executable: "/opt/a%b$c", DataDir: "/var/lib/a b"})
	if !strings.Contains(unit, `"%%"`) && !strings.Contains(unit, `a%%b$$c`) {
		t.Fatal("unit escaping", unit)
	}
}

func TestSystemdStartLimitDuringRollback(t *testing.T) {
	for _, tt := range []struct {
		name, result, fail, want string
		restored, success        bool
	}{
		{"ordinary restart", "start-limit-hit", "", "restart", false, false},
		{"different failure", "exit-code", "", "restart,show", true, false},
		{"query failure", "start-limit-hit", "show", "restart,show", true, false},
		{"reset failure", "start-limit-hit", "reset-failed", "restart,show,reset-failed", true, false},
		{"retry failure", "start-limit-hit", "start", "restart,show,reset-failed,start", true, false},
		{"restored", "start-limit-hit", "", "restart,show,reset-failed,start", true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			systemdTest(t, "")
			if err := writeUnit(systemdPath(), "test"); err != nil {
				t.Fatal(err)
			}
			var calls []string
			systemdExec = func(name string, args ...string) ([]byte, error) {
				if name != "systemctl" || args[len(args)-1] != systemdUnit {
					t.Fatalf("unexpected target %s %v", name, args)
				}
				calls = append(calls, args[0])
				if args[0] == "restart" || args[0] == tt.fail {
					return nil, errors.New("synthetic failure")
				}
				if args[0] == "show" {
					return []byte(tt.result + "\n"), nil
				}
				return nil, nil
			}
			restart := Restart
			if tt.restored {
				restart = RestartRestored
			}
			if err := restart(); (err == nil) != tt.success || strings.Join(calls, ",") != tt.want {
				t.Fatalf("calls %v, error %v", calls, err)
			}
		})
	}
}
