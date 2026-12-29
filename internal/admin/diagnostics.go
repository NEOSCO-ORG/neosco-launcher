package admin

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/capacity"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/database"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/releases"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/shirou/gopsutil/v4/disk"
)

type probe struct {
	Kind        string `json:"kind"`
	Environment string `json:"environment"`
	Key         string `json:"key"`
}
type diagnostic struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	Probe  *probe `json:"probe,omitempty"`
}

func check(name string, ok bool, detail, fix string) diagnostic {
	if !ok {
		return diagnostic{Name: name, Status: "failed", Detail: fix}
	}
	return diagnostic{Name: name, Status: "passed", Detail: detail}
}
func (s *Server) diagnostics(w http.ResponseWriter, r *http.Request, v session) {
	var req probe
	if !decode(w, r, &req) {
		return
	}
	if req.Kind == "local" && req.Key == "" && req.Environment == "" {
		respond(w, 200, s.localChecks(r.Context(), v.identity))
		return
	}
	if !envPattern.MatchString(req.Environment) || !envPattern.MatchString(req.Key) || (req.Kind != "source" && req.Kind != "database") {
		fail(w, 400, "settings", "Select a local check or a configured connection.")
		return
	}
	if err := s.db.Record(v.user, "diagnostics."+req.Kind, req.Environment+"/"+req.Key); err != nil {
		appError(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	result := s.connection(ctx, req)
	result.Probe = &req
	respond(w, 200, []diagnostic{result})
}
func (p probe) label() string {
	kind := "Release source"
	if p.Kind == "database" {
		kind = "Database"
	}
	return kind + " · " + p.Environment + "/" + p.Key
}
func (s *Server) connection(ctx context.Context, p probe) diagnostic {
	if p.Kind == "database" {
		d, password, err := s.db.DatabaseCredential(p.Environment, p.Key)
		if err == nil {
			t := database.Target{Profile: d, Path: s.db.DatabasePath(p.Environment, p.Key), Password: password}
			err = t.Check(ctx, false)
		}
		return check(p.label(), err == nil, "Read-only connection check succeeded.", "Check the profile, database access, TLS settings and local file permissions.")
	}
	src, token, err := s.db.SourceCredential(p.Environment, p.Key)
	var catalogs []releases.Catalog
	if err == nil {
		var client *releases.Client
		client, err = releases.Open(src.URL, token, src.Repository, s.transport)
		if err == nil {
			catalogs, err = client.Discover(ctx)
		}
	}
	fix := "Check the source address, certificate and repository read permissions."
	if err == releases.ErrCatalogMissing || err == releases.ErrCatalogInvalid {
		fix = err.Error()
	}
	if err == nil && len(catalogs) == 0 {
		fix = "No catalogs found. Check the reader grants and publication settings."
	}
	return check(p.label(), err == nil && len(catalogs) > 0, fmt.Sprintf("%d readable catalogs.", len(catalogs)), fix)
}

func (s *Server) localChecks(ctx context.Context, u state.Identity) []diagnostic {
	timeout, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	checks := []diagnostic{
		check("State storage", s.db.CheckStorage(timeout), "Private data directory is writable. SQLite quick check passed.", "Check data permissions, free space and SQLite integrity. Retry when the engine is idle."),
		check("Administration", true, "Authenticated console request received.", ""),
	}
	info, err := disk.Usage(s.db.DataDir())
	space := ""
	if err == nil {
		space = fmt.Sprintf("%.1f GiB free on the data volume.", float64(info.Free)/(1<<30))
	}
	policy, policyErr := capacity.Read()
	checks = append(checks, check("Disk space", err == nil && policyErr == nil && policy.Fits(info.Total, info.Free, 0), space, "Check volume access and the configured free space reserve."))
	bound := false
	if address, _, err := net.SplitHostPort(s.host.Address); err == nil && net.ParseIP(address).IsLoopback() {
		d := net.Dialer{Timeout: time.Second}
		if conn, err := d.DialContext(ctx, "tcp", s.host.Address); err == nil {
			conn.Close()
			bound = true
		}
	}
	checks = append(checks, check("Application TCP listener", bound, "Local TCP listener accepts connections. Check application responses separately.", "Check NEOSCO_PUBLIC_PORT, occupied ports and certificate configuration."))
	if tls := s.host.TLS.Status(); tls != nil {
		checks = append(checks, check("Application TLS", !tls.ReloadFailed && !tls.Expiring && tls.Pending == 0 && tls.Expires != nil, "Loaded certificates are current.", "Check the certificate chain, key permissions, expiry and pending ACME hostnames."))
	} else {
		checks = append(checks, diagnostic{Name: "Application TLS", Status: "inactive", Detail: "No certificate loaded. Check NEOSCO_PUBLIC_TLS if HTTPS is expected."})
	}
	routes, err := s.db.Routes()
	if err != nil {
		checks = append(checks, inventoryFailure("Dedicated ports"))
	}
	for _, r := range routes {
		if r.Port > 0 {
			if a, ok, err := s.db.Application(r.Environment, r.App); err == nil && ok && (a.Desired.Probe == "process" || a.Active != nil && a.Active.Probe == "process") {
				checks = append(checks, diagnostic{Name: "Background worker · " + r.Environment + "/" + r.App, Status: "inactive", Detail: "Non-HTTP process. No public listener required."})
				continue
			}
			checks = append(checks, check("Dedicated TCP listener · "+r.Environment+"/"+r.App, s.host.PortReady(r.Port), fmt.Sprintf("Listening on port %d.", r.Port), fmt.Sprintf("Free port %d and save the route again, or select another port.", r.Port)))
		}
	}
	targets, err := s.db.AlertTargets()
	if err != nil {
		checks = append(checks, inventoryFailure("Alert destinations"))
	}
	for _, t := range targets {
		name := "Alert destination · " + t.Name
		if t.Status == "" {
			checks = append(checks, diagnostic{Name: name, Status: "unchecked", Detail: "No delivery yet. Send a test from Alerts to verify this destination."})
			continue
		}
		checks = append(checks, check(name, t.Status == "sent", "The latest delivery was accepted.", "Review destination credentials and network access, then send a test from Alerts."))
	}
	if bot, err := s.db.TelegramStatus(u); err != nil {
		checks = append(checks, inventoryFailure("Telegram receiver"))
	} else if bot.Status != "off" {
		checks = append(checks, check("Telegram receiver", bot.Status == "connected", "Most recent poll succeeded.", "Review polling status in Alerts. Check connectivity and resolve any receiver conflict."))
	}
	country := s.host.Traffic.CountryStatus()
	countryFix := "Check outbound HTTPS access to ipdeny.com or set NEOSCO_COUNTRY_DATA_URLS, then refresh country data in SecOps."
	switch {
	case country.Networks == 0 && !country.Failed:
		checks = append(checks, diagnostic{Name: "Country data", Status: "inactive", Detail: "No country data downloaded yet. Country checks are skipped until the automatic download completes."})
	case country.Networks == 0:
		detail := country.Error
		if detail == "" {
			detail = "Country data is unavailable."
		}
		checks = append(checks, check("Country data", false, detail+" Country checks are skipped.", countryFix))
	default:
		detail := fmt.Sprintf("%d local networks loaded from the IPDENY.COM IP database.", country.Networks)
		if country.Error != "" {
			detail += " Last refresh failed: " + country.Error
		}
		checks = append(checks, check("Country data", !country.Failed, detail, countryFix))
	}
	if export := s.host.Telemetry.Status(); export.State != "off" {
		if export.State == "pending" {
			checks = append(checks, diagnostic{Name: "OTLP collector", Status: "unchecked", Detail: "Waiting for the first export."})
		} else {
			checks = append(checks, check("OTLP collector", export.State == "accepted", "Last export accepted.", "Check the HTTPS collector, bearer token and OTLP/HTTP signal support."))
		}
	}
	checks = append(checks, s.fleetChecks(ctx, u.Username)...)
	return append(checks, s.profileChecks()...)
}
func inventoryFailure(name string) diagnostic {
	return check(name, false, "", "Check launcher storage and permissions, then retry.")
}
func (s *Server) profileChecks() []diagnostic {
	envs, err := s.db.Environments()
	if err != nil {
		return []diagnostic{inventoryFailure("Environments")}
	}
	var checks []diagnostic
	add := func(p probe) {
		checks = append(checks, diagnostic{Name: p.label(), Status: "unchecked", Detail: "Test this saved connection separately.", Probe: &p})
	}
	seen := map[string]bool{}
	for _, env := range envs {
		sources, err := s.db.Sources(env.Key)
		if err != nil {
			checks = append(checks, inventoryFailure("Release sources · "+env.Key))
		}
		for _, src := range sources {
			add(probe{"source", env.Key, src.Name})
		}
		profiles, err := s.db.Databases(env.Key)
		if err != nil {
			checks = append(checks, inventoryFailure("Databases · "+env.Key))
		}
		for _, d := range profiles {
			add(probe{"database", env.Key, d.Key})
			if seen[d.Engine] {
				continue
			}
			seen[d.Engine] = true
			switch d.Engine {
			case "postgres", "mysql", "mariadb", "sqlserver", "oracle", "sqlite":
				missing := database.MissingTools(d.Engine)
				detail := "Native backup and restore tools found."
				if d.Engine == "sqlite" {
					detail = "Uses the built-in SQLite driver."
				}
				checks = append(checks, check("Backup tools · "+d.Engine, len(missing) == 0, detail, strings.Join(missing, ". ")))
			default:
				checks = append(checks, check("Database driver", false, "", "Select a supported database engine."))
			}
		}
	}
	return checks
}
