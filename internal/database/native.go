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

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

var ErrNative = errors.New("database utility failed. Check the client version, credentials, TLS and database permissions")
var ErrDestination = errors.New("restore requires the original destination (including the Oracle schema owner) and an empty database")

type ToolError struct{ Name string }

func (e ToolError) Error() string {
	return "Install " + e.Name + " on PATH or configure " + toolVariable(e.Name) + " with an absolute executable path"
}
func toolVariable(name string) string {
	return "NEOSCO_" + strings.ReplaceAll(strings.ToUpper(name), "-", "_")
}

func utility(engine string, restore bool) string {
	pair := map[string][2]string{
		"postgres":  {"pg_dump", "pg_restore"},
		"mysql":     {"mysqldump", "mysql"},
		"mariadb":   {"mariadb-dump", "mariadb"},
		"sqlserver": {"mssql-scripter", "sqlcmd"},
		"oracle":    {"exp", "imp"},
	}[engine]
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
	address := t.connectionDestination()
	if t.Profile.Engine == "oracle" {
		// exp and imp operate on the account's schema within the service.
		return fmt.Sprintf("%x", sha256.Sum256([]byte(address+"\x00"+strings.ToUpper(t.Profile.User))))
	}
	return address
}

func (t Target) matchesDestination(saved string) bool {
	// Older Oracle snapshots recorded only the service address.
	return saved == t.destination() || (t.Profile.Engine == "oracle" && saved == t.connectionDestination())
}

func (t Target) connectionDestination() string {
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
	switch t.Profile.Engine {
	case "postgres":
		query = "SELECT pg_database_size(current_database())"
	case "sqlserver":
		query = "SELECT COALESCE(SUM(CAST(size AS BIGINT)),0)*8192 FROM sys.database_files"
	case "oracle":
		query = "SELECT CAST(NVL(SUM(bytes),0) AS NUMBER(19)) FROM user_segments"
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
	switch t.Profile.Engine {
	case "postgres":
		query = "SELECT COUNT(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname <> 'information_schema' AND relkind IN ('r','p','v','m','S','f')"
	case "sqlserver":
		query = "SELECT COUNT(*) FROM sys.objects WHERE is_ms_shipped=0 AND type IN ('U','V','P','PC','FN','IF','TF','TR','TT','SN','SO')"
	case "oracle":
		query = "SELECT COUNT(*) FROM USER_OBJECTS WHERE OBJECT_TYPE IN ('TABLE','VIEW','MATERIALIZED VIEW','SEQUENCE','PROCEDURE','FUNCTION','PACKAGE','PACKAGE BODY','TRIGGER','TYPE','TYPE BODY','SYNONYM') AND OBJECT_NAME NOT LIKE 'BIN$%'"
	}
	var count int64
	if db.QueryRowContext(ctx, query).Scan(&count) != nil {
		return ErrNative
	}
	if count != 0 {
		return ErrDestination
	}
	return nil
}

func nativeEnv(work string) []string {
	env := []string{"HOME=" + work, "USERPROFILE=" + work, "PATH=" + os.Getenv("PATH")}
	for _, key := range []string{"SystemRoot", "SystemDrive", "WINDIR", "ProgramData", "APPDATA", "LOCALAPPDATA", "PATHEXT", "ComSpec", "TEMP", "TMP", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if v, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+v)
		}
	}
	return env
}

func adoValue(v string) string {
	if strings.ContainsAny(v, `;"`) || strings.TrimSpace(v) != v {
		return `"` + strings.ReplaceAll(v, `"`, `""`) + `"`
	}
	return v
}

func sqlServerServer(host string, port int) string {
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return host + "," + strconv.Itoa(port)
}

func sqlServerConnectionString(d state.Database, password string) string {
	encrypt := "true"
	if d.LocalPlaintext {
		encrypt = "false"
	}
	return "Server=tcp:" + sqlServerServer(d.Host, d.Port) +
		";Database=" + adoValue(d.Database) +
		";User ID=" + adoValue(d.User) +
		";Password=" + adoValue(password) +
		";Encrypt=" + encrypt +
		";TrustServerCertificate=false;Connection Timeout=8;Application Name=neosco-launcher"
}

func oracleParam(value string) (string, error) {
	if strings.ContainsAny(value, "\"\r\n") {
		return "", ErrStorage
	}
	if strings.ContainsAny(value, " \t") {
		return `"` + value + `"`, nil
	}
	return value, nil
}

func oracleTNS(d state.Database) string {
	protocol := "TCPS"
	security := "(SECURITY=(SSL_SERVER_DN_MATCH=TRUE))"
	if d.LocalPlaintext {
		protocol = "TCP"
		security = ""
	}
	return "(DESCRIPTION=(ADDRESS=(PROTOCOL=" + protocol + ")(HOST=" + d.Host + ")(PORT=" + strconv.Itoa(d.Port) + "))" +
		"(CONNECT_DATA=(SERVICE_NAME=" + d.Database + "))" + security + ")"
}

// Run the matching vendor client with an isolated configuration and a private
// credential file or child-only environment. Client errors may include data or
// connection details.
func (t Target) nativeBackup(ctx context.Context, stage, raw string) error {
	return t.native(ctx, stage, false, raw)
}

func (t Target) nativeRestore(ctx context.Context, stage, raw string) error {
	return t.native(ctx, stage, true, raw)
}

func (t Target) native(ctx context.Context, stage string, restore bool, raw string) (retErr error) {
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
	work, err := os.MkdirTemp(filepath.Dir(abs), ".client-")
	if err != nil {
		return ErrStorage
	}
	defer os.RemoveAll(work)
	env := nativeEnv(work)
	var args []string
	var stdin io.Reader
	var stdout io.Writer
	var input, output *os.File
	defer func() {
		if input != nil {
			_ = input.Close()
		}
		if output != nil {
			if err := errors.Join(output.Sync(), output.Close()); err != nil && retErr == nil {
				retErr = ErrStorage
			}
		}
	}()
	openInput := func() error {
		f, err := os.Open(raw)
		if err != nil {
			return ErrStorage
		}
		input, stdin = f, f
		return nil
	}
	openOutput := func() error {
		f, err := os.OpenFile(raw, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return ErrStorage
		}
		output, stdout = f, f
		return nil
	}
	switch d.Engine {
	case "postgres":
		config := filepath.Join(work, "credentials")
		escape := strings.NewReplacer("\\", "\\\\", ":", "\\:")
		contents := "*:*:*:*:" + escape.Replace(t.Password) + "\n"
		env = append(env, "PGPASSFILE="+config, "PGCONNECT_TIMEOUT=8")
		if d.LocalPlaintext {
			env = append(env, "PGSSLMODE=disable")
		} else {
			env = append(env, "PGSSLMODE=verify-full", "PGSSLROOTCERT=system")
		}
		args = []string{"--no-password", "--host=" + d.Host, "--port=" + strconv.Itoa(d.Port), "--username=" + d.User, "--dbname=" + d.Database, "--no-owner", "--no-acl"}
		if restore {
			args = append(args, "--single-transaction", "--exit-on-error")
			if err = openInput(); err != nil {
				return err
			}
		} else {
			args = append(args, "--format=custom", "--compress=0")
			if err = openOutput(); err != nil {
				return err
			}
		}
		if err = os.WriteFile(config, []byte(contents), 0600); err != nil {
			return ErrStorage
		}
	case "mysql", "mariadb":
		config := filepath.Join(work, "credentials")
		escape := strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "\t", "\\t")
		contents := "[client]\npassword=\"" + escape.Replace(t.Password) + "\"\n"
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
			if err = openInput(); err != nil {
				return err
			}
		} else {
			args = append(args, "--single-transaction", "--quick", "--hex-blob", "--skip-add-drop-table", "--no-tablespaces")
			if d.Engine == "mysql" {
				args = append(args, "--set-gtid-purged=OFF")
			}
			if err = openOutput(); err != nil {
				return err
			}
		}
		args = append(args, d.Database)
		if err = os.WriteFile(config, []byte(contents), 0600); err != nil {
			return ErrStorage
		}
	case "sqlserver":
		if restore {
			env = append(env, "SQLCMDPASSWORD="+t.Password)
			args = []string{"-S", "tcp:" + sqlServerServer(d.Host, d.Port), "-d", d.Database, "-U", d.User, "-b", "-I", "-x", "-l", "8"}
			if d.LocalPlaintext {
				args = append(args, "-N", "o")
			} else {
				args = append(args, "-N", "m")
			}
			if err = openInput(); err != nil {
				return err
			}
		} else {
			env = append(env, "MSSQL_SCRIPTER_CONNECTION_STRING="+sqlServerConnectionString(d, t.Password))
			args = []string{"--schema-and-data", "--exclude-use-database", "--exclude-types", "DATABASE"}
			if err = openOutput(); err != nil {
				return err
			}
		}
	case "oracle":
		if strings.ContainsAny(t.Password, "\"\r\n") {
			return ErrNative
		}
		if err = os.WriteFile(filepath.Join(work, "tnsnames.ora"), []byte("NEOSCO =\n  "+oracleTNS(d)+"\n"), 0600); err != nil {
			return ErrStorage
		}
		sqlnet := "NAMES.DIRECTORY_PATH = (TNSNAMES)\n"
		if !d.LocalPlaintext {
			sqlnet += "SSL_SERVER_DN_MATCH = TRUE\n"
		}
		if err = os.WriteFile(filepath.Join(work, "sqlnet.ora"), []byte(sqlnet), 0600); err != nil {
			return ErrStorage
		}
		file, err := oracleParam(raw)
		if err != nil {
			return err
		}
		log, err := oracleParam(filepath.Join(work, "client.log"))
		if err != nil {
			return err
		}
		var par strings.Builder
		par.WriteString("userid=" + d.User + `/"` + t.Password + `"@NEOSCO` + "\n")
		par.WriteString("file=" + file + "\n")
		par.WriteString("log=" + log + "\n")
		if restore {
			par.WriteString("fromuser=" + d.User + "\ntouser=" + d.User + "\nrows=y\nignore=n\ncommit=y\n")
		} else {
			par.WriteString("owner=" + d.User + "\nconsistent=y\nstatistics=none\nrows=y\ncompress=n\n")
		}
		parPath := filepath.Join(work, "client.par")
		if err = os.WriteFile(parPath, []byte(par.String()), 0600); err != nil {
			return ErrStorage
		}
		env = append(env, "TNS_ADMIN="+work, "NLS_LANG=AMERICAN_AMERICA.AL32UTF8")
		for _, key := range []string{"ORACLE_HOME", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"} {
			if v, ok := os.LookupEnv(key); ok {
				env = append(env, key+"="+v)
			}
		}
		args = []string{"parfile=" + parPath}
	default:
		return state.ErrInvalid
	}
	cmd := exec.CommandContext(ctx, path, args...)
	configureNativeCmd(cmd)
	cmd.Env, cmd.Stdin, cmd.Stdout = env, stdin, stdout
	if err = cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrNative
	}
	return nil
}
