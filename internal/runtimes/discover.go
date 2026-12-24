// Package runtimes inventories local Java and Node installations without
// executing programs discovered in a search directory.
package runtimes

import (
	"cmp"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

type Runtime struct {
	Name     string `json:"name"`
	Path     string `json:"path"`
	Version  string `json:"version,omitempty"`
	Provider string `json:"provider,omitempty"`
}

func Discover(dataDir string) []Runtime {
	parent, _ := filepath.Abs(filepath.Join(dataDir, "runtimes"))
	entries, _ := os.ReadDir(parent)
	dirs := filepath.SplitList(os.Getenv("PATH"))
	for _, entry := range entries {
		if entry.IsDir() && digestPattern.MatchString(entry.Name()) {
			dirs = append(dirs, filepath.Join(parent, entry.Name(), "bin"))
		}
	}
	if root := os.Getenv("JAVA_HOME"); filepath.IsAbs(root) {
		dirs = append(dirs, filepath.Join(root, "bin"))
	}
	for _, dir := range filepath.SplitList(os.Getenv("NEOSCO_RUNTIME_DIRS")) {
		if filepath.IsAbs(dir) {
			dirs = append(dirs, dir, filepath.Join(dir, "bin"))
		}
	}
	patterns := []string{"/usr/lib/jvm/*/bin", "/Library/Java/JavaVirtualMachines/*/Contents/Home/bin", "/opt/homebrew/opt/node*/bin", "/usr/local/opt/node*/bin"}
	if runtime.GOOS == "windows" {
		patterns = nil
		for _, name := range []string{"ProgramFiles", "ProgramFiles(x86)"} {
			if root := os.Getenv(name); filepath.IsAbs(root) {
				dirs = append(dirs, filepath.Join(root, "nodejs"))
				for _, vendor := range []string{"Java", "Eclipse Adoptium", "Microsoft", "Amazon Corretto"} {
					patterns = append(patterns, filepath.Join(root, vendor, "*", "bin"))
				}
			}
		}
	}
	for _, pattern := range patterns {
		matches, _ := filepath.Glob(pattern)
		dirs = append(dirs, matches...)
	}
	return discover(dirs)
}
func discover(dirs []string) []Runtime {
	out := []Runtime{}
	seen := map[string]bool{}
	for _, dir := range dirs {
		if !filepath.IsAbs(dir) {
			continue
		}
		for _, kind := range []string{"java", "node"} {
			name := kind
			if runtime.GOOS == "windows" {
				name += ".exe"
			}
			path, err := filepath.EvalSymlinks(filepath.Join(dir, name))
			if err != nil || !filepath.IsAbs(path) {
				continue
			}
			key := path
			if runtime.GOOS == "windows" {
				key = strings.ToLower(key)
			}
			if seen[key] {
				continue
			}
			st, err := os.Stat(path)
			if err != nil || !st.Mode().IsRegular() || runtime.GOOS != "windows" && st.Mode()&0111 == 0 {
				continue
			}
			seen[key] = true
			item := Runtime{Name: kind, Path: path}
			root := filepath.Dir(path)
			if strings.EqualFold(filepath.Base(root), "bin") {
				root = filepath.Dir(root)
			}
			item.readVersion(root)
			out = append(out, item)
		}
	}
	slices.SortFunc(out, func(a, b Runtime) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Path, b.Path)) })
	return out
}

var javaVersion = regexp.MustCompile(`(?m)^JAVA_VERSION="([a-zA-Z0-9._+-]{1,64})"\r?$`)
var nodeVersion = regexp.MustCompile(`(?m)^#define[ \t]+NODE_(MAJOR|MINOR|PATCH)_VERSION[ \t]+([0-9]{1,6})\r?$`)

var javaProvider = regexp.MustCompile(`(?m)^IMPLEMENTOR="(Amazon\.com Inc\.|Eclipse Adoptium)"\r?$`)

func (item *Runtime) readVersion(root string) {
	kind := item.Name
	path := filepath.Join(root, "release")
	if kind == "node" {
		path = filepath.Join(root, "include", "node", "node_version.h")
	}
	info, err := os.Lstat(path)
	managedVersion := kind == "node" && os.IsNotExist(err) && digestPattern.MatchString(filepath.Base(root))
	if managedVersion {
		path = filepath.Join(root, ".neosco-node-version")
		info, err = os.Lstat(path)
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 65536 {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 65536))
	if err != nil {
		return
	}
	if managedVersion {
		if nodeRelease.Match(data) {
			item.Version = string(data)
		}
		return
	}
	if kind == "java" {
		if m := javaVersion.FindSubmatch(data); m != nil {
			item.Version = string(m[1])
		}
		if m := javaProvider.FindSubmatch(data); m != nil {
			switch string(m[1]) {
			case "Amazon.com Inc.":
				item.Provider = "corretto"
			case "Eclipse Adoptium":
				item.Provider = "java"
			}
		}
		return
	}
	parts := map[string]string{}
	for _, m := range nodeVersion.FindAllSubmatch(data, -1) {
		parts[string(m[1])] = string(m[2])
	}
	if len(parts) != 3 {
		return
	}
	item.Version = parts["MAJOR"] + "." + parts["MINOR"] + "." + parts["PATCH"]
}
