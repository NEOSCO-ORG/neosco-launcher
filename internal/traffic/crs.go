package traffic

import (
	"fmt"
	"io/fs"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"

	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// One immutable engine for every scope. Only the launcher decides whether to
// enforce a score. No operator text is interpolated into managed directives.
const crsVersion = crs.Version

// Coraza exposes these transaction hooks on the pinned implementation.
// Check them while loading the profile, before accepting any traffic.
type managedTransaction interface {
	types.Transaction
	Variables() plugintypes.TransactionVariables
	RemoveRuleByID(int)
	RemoveRuleTargetByID(int, variables.RuleVariable, string, *regexp.Regexp)
}

var managedEngine = sync.OnceValues(func() (coraza.WAF, error) {
	w, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(crs.FS).WithDirectives(fmt.Sprintf(`
SecRuleEngine DetectionOnly
SecAuditEngine Off
SecRequestBodyAccess On
SecRequestBodyLimit %d
SecRequestBodyNoFilesLimit %d
SecRequestBodyInMemoryLimit %d
SecRequestBodyLimitAction ProcessPartial
SecResponseBodyAccess Off
SecRule REQUEST_HEADERS:Content-Type "^(?i)(?:application/json|application/[^;]+[+]json)(?:;|$)" "id:100001,phase:1,pass,nolog,t:none,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:Content-Type "^(?i)(?:application/xml|text/xml|application/[^;]+[+]xml)(?:;|$)" "id:100002,phase:1,pass,nolog,t:none,ctl:requestBodyProcessor=XML"
Include @crs-setup.conf.example
Include @owasp_crs/REQUEST-*.conf
`, maxBodyInspectBytes, maxBodyInspectBytes, maxBodyInspectBytes)))
	if err != nil {
		return nil, fmt.Errorf("load OWASP CRS %s: %w", crsVersion, err)
	}
	tx := w.NewTransaction()
	defer tx.Close()
	if _, ok := tx.(managedTransaction); !ok {
		return nil, fmt.Errorf("unsupported Coraza transaction API")
	}
	return w, nil
})

// Only request detection families can be excluded. Keep setup and anomaly
// evaluation rules outside the operator-controlled namespace.
func crsRuleID(key string) (int, bool) {
	if len(key) != 10 || !strings.HasPrefix(key, "crs-") {
		return 0, false
	}
	n, err := strconv.Atoi(key[4:])
	return n, err == nil && n >= 911000 && n < 949000
}

func (p *policy) excludeManaged(tx managedTransaction, req inspectRequest, res *inspectResult) {
	for _, key := range p.WAFDisabledRules {
		if id, ok := crsRuleID(key); ok {
			tx.RemoveRuleByID(id)
		}
	}
	for key := range p.ruleExcludes[req.path] {
		if id, ok := crsRuleID(key); ok {
			tx.RemoveRuleByID(id)
			res.exceptions = appendUnique(res.exceptions, key+":"+req.path)
		}
	}
	for i := range p.exceptions {
		ex := &p.exceptions[i]
		for _, key := range ex.ruleIDs {
			id, ok := crsRuleID(key)
			if !ok || !ex.matchesRequestAndRule(req, key) {
				continue
			}
			if len(ex.params) == 0 && len(ex.headers) == 0 {
				tx.RemoveRuleByID(id)
			}
			for param := range ex.params {
				tx.RemoveRuleTargetByID(id, variables.Args, param, nil)
			}
			for name := range ex.headers {
				tx.RemoveRuleTargetByID(id, variables.RequestHeaders, name, nil)
			}
			res.exceptions = appendUnique(res.exceptions, ex.label)
		}
	}
}

func (p *policy) inspectManaged(method, path, query, proto string, ip netip.Addr, headers http.Header, body []byte, res *inspectResult) {
	if p.managed == nil || p.WAF == "off" {
		return
	}
	tx := p.managed.NewTransaction().(managedTransaction)
	defer tx.Close()
	vars := tx.Variables().TX()
	level := []string{strconv.Itoa(p.WAFParanoia)}
	vars.Set("blocking_paranoia_level", level)
	vars.Set("detection_paranoia_level", level)
	vars.Set("inbound_anomaly_score_threshold", []string{strconv.Itoa(p.Threshold)})
	p.excludeManaged(tx, inspectRequest{method: method, ip: ip, path: path}, res)
	if ip.IsValid() {
		tx.ProcessConnection(ip.String(), 0, "", 0)
	}
	uri := path
	if query != "" {
		uri += "?" + query
	}
	tx.ProcessURI(uri, method, proto)
	tx.SetServerName(headers.Get("Host"))
	for name, values := range headers {
		for _, v := range values {
			tx.AddRequestHeader(name, v)
		}
	}
	it := tx.ProcessRequestHeaders()
	var err error
	if it == nil && len(body) > 0 {
		it, _, err = tx.WriteRequestBody(body)
	}
	if it == nil && err == nil {
		it, err = tx.ProcessRequestBody()
	}
	// Read the upstream aggregate, including chains and multi-match scoring.
	// Never record expanded messages, matched values, headers or request URIs.
	score, parseErr := strconv.Atoi(strings.Join(vars.Get("blocking_inbound_anomaly_score"), ""))
	if err != nil || it != nil || parseErr != nil || score < 0 {
		score = p.Threshold
		res.inspectionError = true
		res.matches = append(res.matches, Match{ID: "crs-inspection-error", Score: score, Action: p.WAF})
	} else {
		seen := map[int]bool{}
		for _, match := range tx.MatchedRules() {
			rule := match.Rule()
			id := rule.ID()
			if id < 911000 || id >= 949000 || seen[id] {
				continue
			}
			severity := rule.Severity()
			if severity < types.RuleSeverityCritical || severity > types.RuleSeverityNotice {
				continue
			}
			seen[id] = true
			res.matches = append(res.matches, Match{ID: "crs-" + strconv.Itoa(id), Score: crsSeverityScore(severity), Action: p.WAF})
		}
	}
	res.score += score
	if p.WAF == "block" {
		res.blockScore += score
	}
	if p.WAF == "block" || p.WAF == "challenge" {
		res.challengeScore += score
	}
}

// Default severity weights are displayed alongside each rule. The transaction
// score comes from CRS itself, independently of these per-rule labels.
func crsSeverityScore(severity types.RuleSeverity) int {
	switch severity {
	case types.RuleSeverityCritical:
		return 5
	case types.RuleSeverityError:
		return 4
	case types.RuleSeverityWarning:
		return 3
	case types.RuleSeverityNotice:
		return 2
	default:
		return 0
	}
}

// CRSRule contains only static metadata from the embedded upstream source.
// This catalogue is for the editor. Coraza parses and evaluates the rules.
type CRSRule struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Paranoia    int    `json:"paranoia"`
}

var managedCatalog = sync.OnceValue(func() []CRSRule {
	files, _ := fs.Glob(crs.FS, "@owasp_crs/REQUEST-*.conf")
	idRE := regexp.MustCompile(`\bid:([0-9]{6})\b`)
	msgRE := regexp.MustCompile(`msg:'([^']+)'`)
	levelRE := regexp.MustCompile(`paranoia-level/([1-4])`)
	var catalog []CRSRule
	for _, file := range files {
		data, _ := fs.ReadFile(crs.FS, file)
		for _, line := range strings.Split(strings.ReplaceAll(string(data), "\\\n", " "), "\n") {
			if !strings.HasPrefix(line, "SecRule ") {
				continue
			}
			id, msg, level := idRE.FindStringSubmatch(line), msgRE.FindStringSubmatch(line), levelRE.FindStringSubmatch(line)
			if len(id) < 2 || len(msg) < 2 || len(level) < 2 {
				continue
			}
			key := "crs-" + id[1]
			if _, ok := crsRuleID(key); !ok {
				continue
			}
			pl, _ := strconv.Atoi(level[1])
			catalog = append(catalog, CRSRule{key, msg[1], pl})
		}
	}
	return catalog
})

// Bound metrics labels to the shipped catalogue, never to arbitrary user IDs.
var managedIDs = sync.OnceValue(func() map[string]bool {
	ids := map[string]bool{}
	for _, rule := range managedCatalog() {
		ids[rule.ID] = true
	}
	return ids
})
