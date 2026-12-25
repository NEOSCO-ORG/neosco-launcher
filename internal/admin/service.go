package admin

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/service"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/update"
)

// WithService reports the current engine ownership mode to the console. It
// does not change capabilities; service and user mode share the same API.
func (s *Server) WithService(manager, executable, dataDir string) *Server {
	s.serviceManager = manager
	s.serviceExe = executable
	s.serviceDataDir = dataDir
	return s
}

func (s *Server) hostService(w http.ResponseWriter, r *http.Request, v session) {
	apps, err := s.db.Applications("")
	if err != nil {
		fail(w, 500, "state", "Cannot read application startup policies.")
		return
	}
	startup := map[string]int{"restore": 0, "always": 0, "manual": 0}
	for _, a := range apps {
		if a.Desired.Kind == "process" {
			startup[a.Supervision.StartupMode()]++
		}
	}
	exe := s.serviceExe
	if exe == "" {
		if resolved, err := os.Executable(); err == nil {
			if path, err := filepath.EvalSymlinks(resolved); err == nil {
				resolved = path
			}
			exe = resolved
		}
	}
	dataDir := s.serviceDataDir
	if dataDir == "" {
		dataDir = s.db.DataDir()
	}
	manager := s.serviceManager
	if !service.SupportedManager(manager) {
		manager = ""
	}
	respond(w, 200, map[string]any{
		"mode":             service.Mode(manager),
		"manager":          manager,
		"serviceName":      service.Name,
		"executable":       exe,
		"dataDir":          dataDir,
		"desktopManaged":   update.DesktopManaged(exe),
		"startup":          startup,
		"installCommand":   service.Name + " service install --data-dir " + dataDir,
		"applicationCount": len(apps),
	})
}

func (s *Server) stopAll(w http.ResponseWriter, r *http.Request, v session) {
	var req struct {
		Confirm bool `json:"confirm"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !req.Confirm {
		fail(w, 400, "confirmation", "Confirm that every managed application will be stopped.")
		return
	}
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(time.Hour)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		fail(w, 500, "deadline", "Could not begin stopping applications.")
		return
	}
	summary, err := s.host.StopAll(r.Context(), v.user)
	if err != nil {
		appError(w, err)
		return
	}
	respond(w, 200, summary)
}

func (s *Server) localStopAll(w http.ResponseWriter, r *http.Request) {
	s.stateMu.Lock()
	token := s.localToken
	s.stateMu.Unlock()
	if !same(r.Header.Get("X-Neosco-Local-Token"), token) {
		fail(w, 401, "credential", "Use the local launcher credential.")
		return
	}
	var req struct {
		Confirm bool `json:"confirm"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !req.Confirm {
		fail(w, 400, "confirmation", "Confirm that every managed application will be stopped.")
		return
	}
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(time.Hour)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		fail(w, 500, "deadline", "Could not begin stopping applications.")
		return
	}
	summary, err := s.host.StopAll(r.Context(), "local-cli")
	if err != nil {
		appError(w, err)
		return
	}
	respond(w, 200, summary)
}
