package database

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"filippo.io/age"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

// Seal the private identity once. Scheduled jobs use only the public recipient.
// Each snapshot keeps its own sealed identity through future key rotations.
func ProtectSchedule(p *state.Schedule, pass string) error {
	if utf8.RuneCountInString(pass) < 16 {
		return ErrPassword
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		return ErrBackup
	}
	lock, err := age.NewScryptRecipient(pass)
	if err != nil {
		return ErrPassword
	}
	lock.SetWorkFactor(16)
	var sealed bytes.Buffer
	stream, err := age.Encrypt(&sealed, lock)
	if err != nil {
		return ErrBackup
	}
	if _, err = io.WriteString(stream, identity.String()); err != nil || stream.Close() != nil {
		return ErrBackup
	}
	p.Recipient = identity.Recipient().String()
	p.Wrapped = base64.StdEncoding.EncodeToString(sealed.Bytes())
	p.Encrypted = true
	return nil
}
func unseal(lock age.Identity, wrapped string) (age.Identity, error) {
	if wrapped == "" {
		return lock, nil
	}
	sealed, err := base64.StdEncoding.DecodeString(wrapped)
	if err != nil {
		return nil, ErrVerify
	}
	stream, err := age.Decrypt(bytes.NewReader(sealed), lock)
	if err != nil {
		return nil, ErrVerify
	}
	key, err := io.ReadAll(stream)
	if err != nil {
		return nil, ErrVerify
	}
	return age.ParseX25519Identity(string(key))
}
func (t Target) ScheduledBackup(ctx context.Context, p state.Schedule) (state.Snapshot, error) {
	var recipient age.Recipient
	if p.Encrypted {
		key, err := age.ParseX25519Recipient(p.Recipient)
		if err != nil || p.Wrapped == "" {
			return state.Snapshot{}, ErrBackup
		}
		recipient = key
	}
	item, err := t.backup(ctx, recipient)
	item.Wrapped = p.Wrapped
	item.Scheduled = true
	return item, err
}
func (t Target) Prune(db *state.Store, env string, keep int) error {
	if keep < 1 {
		return state.ErrInvalid
	}
	history, err := db.Snapshots(env, t.Profile.Key)
	if err != nil {
		return err
	}
	for _, item := range history {
		if !item.Scheduled {
			continue
		}
		if keep > 0 {
			keep--
			continue
		}
		if !filepath.IsLocal(item.ID) || filepath.Base(item.ID) != item.ID || strings.HasPrefix(item.ID, ".") {
			return ErrStorage
		}
		if err = os.RemoveAll(filepath.Join(filepath.Dir(t.Path), "backups", item.ID)); err != nil {
			return ErrStorage
		}
		if err = db.ForgetScheduled(env, t.Profile.Key, item.ID); err != nil {
			return err
		}
	}
	return nil
}
