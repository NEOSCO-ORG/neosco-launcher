//go:build darwin

package service

import (
	"os"
	"strings"
	"testing"
)

func TestRenderLaunchdPlistRunsAsDataDirectoryOwner(t *testing.T) {
	options := Options{Executable: "/Applications/Neosco Launcher.app/Contents/Resources/neosco-launcher", DataDir: "/Users/alex/Library/Application Support/neosco-launcher/v1"}
	plist := renderLaunchdPlist(options, "alex")
	if !strings.Contains(plist, "<key>UserName</key><string>alex</string>") {
		t.Fatal("UserName missing from plist", plist)
	}
	if !strings.Contains(plist, "<string>/Users/alex/Library/Application Support/neosco-launcher/v1</string>") {
		t.Fatal("data directory missing from plist", plist)
	}
	if strings.Contains(renderLaunchdPlist(options, ""), "<key>UserName</key>") {
		t.Fatal("empty user emitted")
	}
	if !strings.Contains(renderLaunchdPlist(options, "a&b"), "<string>a&amp;b</string>") {
		t.Fatal("user was not XML escaped")
	}
}

func TestLaunchdDataDirUser(t *testing.T) {
	dir := t.TempDir()
	old := launchdUserLookup
	launchdUserLookup = func(uid uint32) (string, error) {
		if uid == 0 {
			return "root", nil
		}
		return "alex", nil
	}
	defer func() { launchdUserLookup = old }()
	if uid := os.Getuid(); uid != 0 {
		if got := launchdDataDirUser(dir); got != "alex" {
			t.Fatal("owner lookup", got)
		}
	}
	if got := launchdDataDirUser(dir + "/missing"); got != "" {
		t.Fatal("missing directory returned a user", got)
	}
}
