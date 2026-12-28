package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/update"
)

type desktopDownloadOutput struct {
	Path    string `json:"path"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
}

func desktopUpdateCommand(ctx context.Context, args []string, out io.Writer) error {
	if len(args) < 1 {
		return errors.New("usage: neosco-launcher desktop-update check|download [--data-dir DIRECTORY]")
	}
	sub := args[0]
	args = args[1:]
	if sub != "check" && sub != "download" {
		return errors.New("usage: neosco-launcher desktop-update check|download [--data-dir DIRECTORY]")
	}
	flags := flag.NewFlagSet("desktop-update "+sub, flag.ContinueOnError)
	dir := flags.String("data-dir", os.Getenv("NEOSCO_DATA_DIR"), "private launcher data directory")
	var targetVersion, targetSHA string
	if sub == "download" {
		flags.StringVar(&targetVersion, "version", "", "reviewed update version")
		flags.StringVar(&targetSHA, "sha256", "", "reviewed installer SHA-256")
	}
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected arguments, see --help")
	}
	resolvedDir, err := dataDirDefault(*dir)
	if err != nil {
		return err
	}
	metadataURL := state.ReadUpdateURL(resolvedDir)
	if metadataURL == "" {
		metadataURL = update.DefaultMetadataURL
	}
	if sub == "check" {
		result := update.CheckDesktop(ctx, identity(), metadataURL, loadUpdateKey(), nil, time.Now())
		return json.NewEncoder(out).Encode(result)
	}
	_, err = downloadDesktopUpdate(ctx, identity(), metadataURL, loadUpdateKey(), nil, resolvedDir, runtime.GOOS, runtime.GOARCH, targetVersion, targetSHA, out)
	return err
}

func downloadDesktopUpdate(
	ctx context.Context,
	currentVersion string,
	metadataURL string,
	publicKey ed25519.PublicKey,
	transport http.RoundTripper,
	dataDir string,
	goos string,
	goarch string,
	targetVersion string,
	targetSHA string,
	out io.Writer,
) (desktopDownloadOutput, error) {
	targetVersion = strings.TrimSpace(targetVersion)
	targetSHA = strings.TrimSpace(targetSHA)
	if targetVersion == "" || !update.ValidDigest(targetSHA) {
		return desktopDownloadOutput{}, errors.New("specify the reviewed --version and --sha256")
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return desktopDownloadOutput{}, update.ErrKey
	}
	manifest, err := update.FetchManifest(ctx, metadataURL, publicKey, transport)
	if err != nil {
		return desktopDownloadOutput{}, err
	}
	artifact, err := update.SelectDesktopArtifact(manifest, goos, goarch)
	if err != nil {
		return desktopDownloadOutput{}, err
	}
	if manifest.Version != targetVersion || artifact.SHA256 != targetSHA {
		return desktopDownloadOutput{}, errors.New("update metadata changed after review; check for updates again")
	}
	if !update.Newer(currentVersion, manifest.Version) {
		return desktopDownloadOutput{}, errors.New("selected update is not newer than the current version")
	}
	staged, err := update.DownloadDesktop(ctx, metadataURL, artifact, transport, dataDir)
	if err != nil {
		return desktopDownloadOutput{}, err
	}
	if err := update.VerifyFile(staged, artifact.Size, artifact.SHA256); err != nil {
		_ = os.Remove(staged)
		return desktopDownloadOutput{}, err
	}
	result := desktopDownloadOutput{
		Path:    staged,
		Version: manifest.Version,
		SHA256:  artifact.SHA256,
		Size:    artifact.Size,
	}
	if out != nil {
		if err := json.NewEncoder(out).Encode(result); err != nil {
			return desktopDownloadOutput{}, err
		}
	}
	return result, nil
}
