package hosting

import (
	"errors"
	"golang.org/x/net/netutil"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

var ErrPort = errors.New("choose an available application port from 1024 to 65535 outside the reserved range")

func (h *Host) Ports() state.PortPlan { return h.db.Ports() }

// Bind first so an occupied replacement can never displace a working route.
func (h *Host) replaceRoute(actor string, r state.Route) error {
	old := h.Route(r.Environment, r.App)
	h.dedicatedMu.Lock()
	defer h.dedicatedMu.Unlock()
	if h.closed {
		return ErrAction
	}
	var listener net.Listener
	if r.Port != 0 && (old.Port != r.Port || h.dedicated[r.Port] == nil) {
		var err error
		listener, err = h.bindPort(r)
		if err != nil {
			return err
		}
	}
	if err := h.db.SetRoute(actor, r); err != nil {
		if listener != nil {
			listener.Close()
		}
		return err
	}
	if old.Port != r.Port && h.dedicated[old.Port] != nil {
		h.dedicated[old.Port].Close()
		delete(h.dedicated, old.Port)
	}
	if listener != nil {
		h.servePort(r, listener)
	}
	return h.RefreshRoutes()
}

func (h *Host) bindPort(r state.Route) (net.Listener, error) {
	if h.Address == "" || r.App == "" || r.Port < 1024 || r.Port > 65535 || h.Ports().Reserved(r.Port) || h.dedicated[r.Port] != nil {
		return nil, ErrPort
	}
	l, err := net.Listen("tcp4", target(r.Port))
	if err != nil {
		return nil, ErrPort
	}
	return l, nil
}

func (h *Host) servePort(r state.Route, l net.Listener) {
	addr := l.Addr().String()
	id := "/" + r.Environment + "/" + r.App + "/"
	l = netutil.LimitListener(l, 512)
	server := &http.Server{ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32768, Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Host != addr {
			domain := h.Route(r.Environment, r.App).Domain
			if !h.TLS.Allows(domain) || req.Host != net.JoinHostPort(domain, strconv.Itoa(r.Port)) {
				http.NotFound(w, req)
				return
			}
		}
		if req.TLS != nil && h.TLS.automatic != nil && !strings.EqualFold(req.TLS.ServerName, h.Route(r.Environment, r.App).Domain) {
			http.NotFound(w, req)
			return
		}
		h.serveApplication(w, req, id)
	})}
	if h.TLS != nil {
		server.TLSConfig = h.TLS.Config()
	}
	h.dedicated[r.Port] = server
	go func() {
		if server.TLSConfig != nil {
			server.ServeTLS(l, "", "")
		} else {
			server.Serve(l)
		}
		h.dedicatedMu.Lock()
		defer h.dedicatedMu.Unlock()
		if h.dedicated[r.Port] == server {
			delete(h.dedicated, r.Port)
		}
	}()
}

// Restore fixed assignments without silently moving an app to a different port.
func (h *Host) RestorePorts() {
	h.dedicatedMu.Lock()
	defer h.dedicatedMu.Unlock()
	if h.closed {
		return
	}
	h.routesMu.RLock()
	settings := h.mapping.settings
	h.routesMu.RUnlock()
	for _, r := range settings {
		if r.Port == 0 || h.dedicated[r.Port] != nil {
			continue
		}
		if worker, err := h.workerRoute(r); worker || err != nil {
			continue
		}
		l, err := h.bindPort(r)
		if err != nil {
			h.db.RecordOutcome("launcher", "route.port-unavailable", r.Environment+"/"+r.App, state.OutcomeFailure)
			continue
		}
		h.servePort(r, l)
	}
}
func (h *Host) PortReady(port int) bool {
	h.dedicatedMu.Lock()
	defer h.dedicatedMu.Unlock()
	return h.dedicated[port] != nil
}
func (h *Host) ClosePorts() {
	h.dedicatedMu.Lock()
	h.closed = true
	for p, srv := range h.dedicated {
		srv.Close()
		delete(h.dedicated, p)
	}
	h.dedicatedMu.Unlock()
	h.rootCache.closeAll()
	h.versionedAssets.clear()
}
