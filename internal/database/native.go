package database

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

var ErrNative = errors.New("database utility failed. Check the client version, credentials, TLS and database permissions")
var ErrDestination = errors.New("restore requires the original connection destination and an empty database")

type ToolError struct{ Name string }

func (e ToolError) Error() string {
	return "Install " + e.Name + " on PATH or configure " + toolVariable(e.Name) + " with an absolute executable path"
}
func toolVariable(name string) string {
	return "NEOSCO_" + strings.ReplaceAll(strings.ToUpper(name), "-", "_")
}

func utility(engine string, restore bool) string {
	pair := map[string][2]string{"postgres": {"pg_dump", "pg_restore"}, "mysql": {"mysqldump", "mysql"}, "mariadb": {"mariadb-dump", "mariadb"}}[engine]
	if restore {
		return pair[1]
	}
	return pair[0]
}
func toolPath(name string) (string, error) {
	executable := name
	if override, ok := os.LookupEnv(toolVariable(name)); ok {
		if !filepath.IsAbs(override) {
			return "", ToolError{name}
		}
		executable = override
	}
	path, err := exec.LookPath(executable)
	if err != nil || !filepath.IsAbs(path) {
		return "", ToolError{name}
	}
	return path, nil
}
func MissingTools(engine string) []string {
	var result []string
	for _, restore := range []bool{false, true} {
		if name := utility(engine, restore); name != "" {
			if _, err := toolPath(name); err != nil {
				result = append(result, err.Error())
			}
		}
	}
	return result
}

func (t Target) destination() string {
	d := t.Profile
	if d.Engine == "sqlite" {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%d\x00%s", d.Engine, d.Host, d.Port, d.Database))))
}

func (t Target) estimate(ctx context.Context) (int64, error) {
	if t.Profile.Engine == "sqlite" {
		f, err := os.Stat(t.Path)
		if err != nil {
			return 0, ErrStorage
		}
		return f.Size(), nil
	}
	db, err := t.open(true)
	if err != nil {
		return 0, ErrConnect
	}
	defer db.Close()
	query := "SELECT COALESCE(SUM(data_length+index_length),0) FROM information_schema.tables WHERE table_schema=DATABASE()"
	if t.Profile.Engine == "postgres" {
		query = "SELECT pg_database_size(current_database())"
	}
	var total int64
	if db.QueryRowContext(ctx, query).Scan(&total) != nil || total < 0 {
		return 0, ErrNative
	}
	return total, nil
}

func (t Target) empty(ctx context.Context) error {
	db, err := t.open(true)
	if err != nil {
		return ErrConnect
	}
	defer db.Close()
	query := "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE()"
	if t.Profile.Engine == "postgres" {
		query = "SELECT COUNT(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname <> 'information_schema' AND relkind IN ('r','p','v','m','S','f')"
	}
	var count int
	if db.QueryRowContext(ctx, query).Scan(&count) != nil {
		return ErrNative
	}
	if count != 0 {
		return ErrDestination
	}
	return nil
}

// Run the matching vendor client with an isolated configuration and a private
// credential file. Client errors may include data or connection details.
func (t Target) native(ctx context.Context, stage string, in io.Reader, out io.Writer) error {
	restore := in != nil
	d := t.Profile
	path, err := toolPath(utility(d.Engine, restore))
	if err != nil {
		return err
	}
	if strings.HasPrefix(d.Database, "-") || strings.ContainsAny(d.Database, "=:") {
		return ErrNative
	}
	abs, err := filepath.Abs(stage)
	if err != nil {
		return ErrStorage
	}
	abs, err = os.MkdirTemp(filepath.Dir(abs), ".client-")
	if err != nil {
		return ErrStorage
	}
	defer os.RemoveAll(abs)
	config := filepath.Join(abs, "credentials")
	env := []string{"HOME=" + abs, "USERPROFILE=" + abs, "PATH=" + os.Getenv("PATH")}
	for _, key := range []string{"SystemRoot", "WINDIR", "TEMP", "TMP", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if v, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+v)
		}
	}
	var args []string
	var contents string
	if d.Engine == "postgres" {
		escape := strings.NewReplacer("\\", "\\\\", ":", "\\:")
		contents = "*:*:*:*:" + escape.Replace(t.Password) + "\n"
		env = append(env, "PGPASSFILE="+config, "PGCONNECT_TIMEOUT=8")
		if d.LocalPlaintext {
			env = append(env, "PGSSLMODE=disable")
		} else {
			env = append(env, "PGSSLMODE=verify-full", "PGSSLROOTCERT=system")
		}
		args = []string{"--no-password", "--host=" + d.Host, "--port=" + strconv.Itoa(d.Port), "--username=" + d.User, "--dbname=" + d.Database, "--no-owner", "--no-acl"}
		if restore {
			args = append(args, "--single-transaction", "--exit-on-error")
		} else {
			args = append(args, "--format=custom", "--compress=0")
		}
	} else {
		escape := strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "\t", "\\t")
		contents = "[client]\npassword=\"" + escape.Replace(t.Password) + "\"\n"
		args = []string{"--defaults-file=" + config, "--protocol=TCP", "--host=" + d.Host, "--port=" + strconv.Itoa(d.Port), "--user=" + d.User}
		if d.Engine == "mysql" {
			mode := "VERIFY_IDENTITY"
			if d.LocalPlaintext {
				mode = "DISABLED"
			}
			args = append(args, "--ssl-mode="+mode)
		} else if d.LocalPlaintext {
			args = append(args, "--skip-ssl")
		} else {
			args = append(args, "--ssl", "--ssl-verify-server-cert")
		}
		if restore {
			args = append(args, "--binary-mode", "--local-infile=0")
		} else {
			args = append(args, "--single-transaction", "--quick", "--hex-blob", "--skip-add-drop-table", "--no-tablespaces")
			if d.Engine == "mysql" {
				args = append(args, "--set-gtid-purged=OFF")
			}
		}
		args = append(args, d.Database)
	}
	if err = os.WriteFile(config, []byte(contents), 0600); err != nil {
		return ErrStorage
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env, cmd.Stdin, cmd.Stdout = env, in, out
	if err = cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrNative
	}
	return nil
}
