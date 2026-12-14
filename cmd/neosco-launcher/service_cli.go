package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/service"
)

var (
	serviceInstall   = service.Install
	serviceUninstall = service.Uninstall
	serviceQuery     = service.Query
	serviceStart     = service.Start
	serviceStop      = service.Stop
	serviceRestart   = service.Restart
)

func dataDirDefault(dir string) (string, error) {
	if dir != "" {
		return dir, nil
	}
	config, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(config, "neosco-launcher", "v1"), nil
}

func serviceDir(dir string) (string, error) {
	resolved, err := dataDirDefault(dir)
	if err != nil {
		return "", err
	}
	return filepath.Abs(resolved)
}

func currentExecutable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return filepath.Abs(exe)
}

func serviceCommand(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: neosco-launcher service <install|uninstall|status|start|stop|restart|run> [--data-dir DIRECTORY]")
	}
	sub, rest := args[0], args[1:]
	flags := flag.NewFlagSet("service "+sub, flag.ContinueOnError)
	dir := flags.String("data-dir", os.Getenv("NEOSCO_DATA_DIR"), "private launcher data directory")
	stopApps := false
	if sub == "stop" {
		flags.BoolVar(&stopApps, "stop-all", false, "stop all managed applications before stopping the service")
	}
	if err := flags.Parse(rest); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected arguments, see --help")
	}
	switch sub {
	case "install":
		dataDir, err := serviceDir(*dir)
		if err != nil {
			return err
		}
		exe, err := currentExecutable()
		if err != nil {
			return err
		}
		st, err := serviceInstall(service.Options{Executable: exe, DataDir: dataDir})
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Installed %s as a %s service (%s).\n", service.Name, st.Manager, st.Path)
		if st.Detail != "" {
			fmt.Fprintf(out, "Status: %s.\n", st.Detail)
		}
		return nil
	case "uninstall":
		if err := serviceUninstall(); err != nil {
			return err
		}
		fmt.Fprintf(out, "Removed %s service. Launcher data was preserved.\n", service.Name)
		return nil
	case "status":
		st, err := serviceQuery()
		if err != nil {
			return err
		}
		if !st.Installed {
			fmt.Fprintf(out, "%s service: not installed (%s)\n", service.Name, st.Manager)
			return nil
		}
		state := "stopped"
		if st.Running {
			state = "running"
		}
		detail := ""
		if st.Detail != "" {
			detail = " · " + st.Detail
		}
		fmt.Fprintf(out, "%s service: installed, %s%s (%s)\n", service.Name, state, detail, st.Path)
		return nil
	case "start":
		if err := serviceStart(); err != nil {
			return err
		}
		fmt.Fprintf(out, "%s service started.\n", service.Name)
		return nil
	case "stop":
		if stopApps {
			dataDir, err := serviceDir(*dir)
			if err != nil {
				return err
			}
			summary, err := stopAllRuntime(filepath.Join(dataDir, "runtime.json"))
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "Stopped %d applications.\n", summary.Stopped)
		}
		if err := serviceStop(); err != nil {
			return err
		}
		fmt.Fprintf(out, "%s service stopped.\n", service.Name)
		return nil
	case "restart":
		if err := serviceRestart(); err != nil {
			return err
		}
		fmt.Fprintf(out, "%s service restarted.\n", service.Name)
		return nil
	case "run":
		dataDir, err := serviceDir(*dir)
		if err != nil {
			return err
		}
		return runServiceCommand(ctx, dataDir, filepath.Join(dataDir, "runtime.json"), out)
	default:
		return errors.New("unknown service command, see --help")
	}
}

func stopAllCommand(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("stop-all", flag.ContinueOnError)
	dir := flags.String("data-dir", os.Getenv("NEOSCO_DATA_DIR"), "private launcher data directory")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected arguments, see --help")
	}
	dataDir, err := serviceDir(*dir)
	if err != nil {
		return err
	}
	summary, err := stopAllRuntime(filepath.Join(dataDir, "runtime.json"))
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Stopped %d applications.\n", summary.Stopped)
	return nil
}

type stopAllResult struct {
	Environment string `json:"environment"`
	App         string `json:"app"`
	Status      string `json:"status"`
}

type stopAllResponse struct {
	Stopped int             `json:"stopped"`
	Failed  int             `json:"failed"`
	Results []stopAllResult `json:"results"`
}

func stopAllRuntime(path string) (stopAllResponse, error) {
	var result stopAllResponse
	data, err := os.ReadFile(path)
	if err != nil {
		return result, fmt.Errorf("start the launcher with this data directory first: %w", err)
	}
	var rt discovery
	if err = json.Unmarshal(data, &rt); err != nil || rt.LocalToken == "" || rt.URL == "" {
		return result, errors.New("invalid runtime file")
	}
	base, err := url.Parse(rt.URL)
	if err != nil || base.Host == "" {
		return result, errors.New("invalid runtime file")
	}
	endpoint := strings.TrimRight(rt.URL, "/") + "/api/v1/service/stop-all"
	req, err := http.NewRequest("POST", endpoint, strings.NewReader(`{"confirm":true}`))
	if err != nil {
		return result, err
	}
	req.Header.Set("Origin", "http://"+base.Host)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Neosco-Local-Token", rt.LocalToken)
	client := http.Client{Timeout: 5 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return result, errors.New("cannot reach the running launcher")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		var problem struct{ Message string }
		_ = json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&problem)
		if problem.Message != "" {
			return result, fmt.Errorf("launcher rejected stop-all: %s", problem.Message)
		}
		return result, fmt.Errorf("launcher rejected stop-all (status %d)", res.StatusCode)
	}
	if err = json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&result); err != nil {
		return result, errors.New("invalid launcher response")
	}
	if result.Failed > 0 {
		var failed []string
		for _, row := range result.Results {
			if row.Status != "stopped" {
				failed = append(failed, row.Environment+"/"+row.App)
			}
		}
		return result, fmt.Errorf("stopped %d applications; failed to stop: %s", result.Stopped, strings.Join(failed, ", "))
	}
	return result, nil
}
