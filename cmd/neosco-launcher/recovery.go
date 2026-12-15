package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"golang.org/x/term"
)

func bundle(command, dir, file string, raw bool, out io.Writer) error {
	if file == "" {
		return errors.New("choose a new backup file with --file")
	}
	if raw {
		return backupState(dir, file, "", true)
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return errors.New("use --file and an interactive terminal")
	}
	fmt.Fprint(out, "Recovery passphrase ")
	pass, err := term.ReadPassword(fd)
	fmt.Fprintln(out)
	if err != nil {
		return err
	}
	if command == "restore" {
		return state.Restore(dir, file, string(pass))
	}
	fmt.Fprint(out, "Confirm passphrase ")
	again, err := term.ReadPassword(fd)
	fmt.Fprintln(out)
	if err != nil || !bytes.Equal(pass, again) {
		return errors.New("passphrases do not match")
	}
	return backupState(dir, file, string(pass), false)
}

func backupState(dir, file, password string, raw bool) error {
	if _, err := os.Stat(filepath.Join(dir, "state.db")); err != nil {
		return errors.New("choose an existing data directory")
	}
	db, err := state.Open(dir, "")
	if err != nil {
		return err
	}
	defer db.Close()
	if raw {
		return db.RawBackup(file)
	}
	return db.Backup(file, password)
}
