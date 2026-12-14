package service

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateAndModes(t *testing.T) {
	valid, err := Validate(Options{Executable: " /opt/bin/neosco-launcher ", DataDir: " /var/lib/neosco "})
	if err == nil {
		t.Fatal("untrimmed paths accepted")
	}
	_ = valid
	for _, tc := range []Options{
		{Executable: "relative", DataDir: "/var/lib/neosco"},
		{Executable: "/opt/bin/neosco-launcher", DataDir: "relative"},
		{Executable: "/opt/bin/neosco-launcher", DataDir: "/var/lib/bad\nunit"},
		{Executable: "/", DataDir: "/var/lib/neosco"},
		{Executable: "/opt/bin/neosco-launcher", DataDir: "/"},
	} {
		if _, err := Validate(tc); err == nil {
			t.Fatal("invalid options accepted", tc)
		}
	}
	clean, err := Validate(Options{Executable: filepath.Join(t.TempDir(), "bin"), DataDir: filepath.Join(t.TempDir(), "data", "..", "data")})
	if err != nil || !filepath.IsAbs(clean.Executable) || !filepath.IsAbs(clean.DataDir) || strings.Contains(clean.DataDir, "..") {
		t.Fatal("valid options", clean, err)
	}
	t.Setenv("NEOSCO_SERVICE_MANAGER", "systemd")
	if DetectManager() != "systemd" || Mode("systemd") != "service" || !SupportedManager("launchd") || !SupportedManager("windows") {
		t.Fatal("service manager detection")
	}
	t.Setenv("NEOSCO_SERVICE_MANAGER", "unknown")
	if DetectManager() != "" || Mode("unknown") != "user" || SupportedManager("unknown") {
		t.Fatal("unknown manager accepted")
	}
	if !errors.Is(ErrExists, ErrExists) {
		t.Fatal("errors")
	}
}
