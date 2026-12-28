package admin

import (
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/traffic"
)

func jsonFieldNames(t reflect.Type) []string {
	var fields []string
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if name == "" {
			name = f.Name
		}
		fields = append(fields, name)
	}
	return fields
}

func assertStructSchemaParity(t *testing.T, label string, typ reflect.Type, props map[string]json.RawMessage) {
	t.Helper()
	if len(props) == 0 {
		t.Fatalf("%s: schema properties missing or empty", label)
	}
	for _, field := range jsonFieldNames(typ) {
		if _, ok := props[field]; !ok {
			t.Errorf("%s: OpenAPI schema missing JSON field %q from %s", label, field, typ)
		}
	}
}

func TestPublishedContract(t *testing.T) {
	s, _ := newServer(t)
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "http://"+host+Base+"openapi.json", nil)
	r.RemoteAddr = "127.0.0.1:12345"
	s.ServeHTTP(w, r)
	var spec struct {
		OpenAPI    string
		Paths      map[string]map[string]json.RawMessage
		Components struct {
			Schemas map[string]json.RawMessage
		}
	}
	if err = json.Unmarshal(w.Body.Bytes(), &spec); err != nil || spec.OpenAPI != "3.1.0" {
		t.Fatal("invalid contract", err)
	}
	for _, path := range []string{"/fleet/spokes/configure", "/fleet/spokes/remove", "/fleet/links/revoke"} {
		var op struct{ Responses map[string]json.RawMessage }
		if json.Unmarshal(spec.Paths[path]["post"], &op) != nil || op.Responses["204"] == nil || op.Responses["200"] != nil {
			t.Errorf("expected no-content response for %s", path)
		}
	}
	routes := map[string]bool{}
	for path, methods := range spec.Paths {
		for method := range methods {
			routes[strings.ToUpper(method)+" "+strings.TrimSuffix(api, "/")+path] = true
		}
	}
	for _, pattern := range s.operations {
		if !routes[pattern] {
			t.Errorf("undocumented route %s", pattern)
		}
		delete(routes, pattern)
	}
	for pattern := range routes {
		t.Errorf("unimplemented operation %s", pattern)
	}

	assertSecOpsSchemaParity(t, spec.Paths, spec.Components.Schemas)
}

func assertSecOpsSchemaParity(t *testing.T, paths map[string]map[string]json.RawMessage, schemas map[string]json.RawMessage) {
	t.Helper()

	type objSchema struct {
		Properties           map[string]json.RawMessage `json:"properties"`
		Items                json.RawMessage            `json:"items"`
		AdditionalProperties json.RawMessage            `json:"additionalProperties"`
		Enum                 []string                   `json:"enum"`
		MaxItems             int                        `json:"maxItems"`
		OneOf                []json.RawMessage          `json:"oneOf"`
		Type                 any                        `json:"type"`
	}
	unmarshalSchema := func(label string, raw json.RawMessage) objSchema {
		t.Helper()
		var out objSchema
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("%s: failed to unmarshal schema: %v", label, err)
		}
		return out
	}

	// 1. TrafficSettings parity with traffic.Settings, WAFException, and RateRule.
	ts := unmarshalSchema("components.schemas.TrafficSettings", schemas["TrafficSettings"])
	assertStructSchemaParity(t, "TrafficSettings", reflect.TypeFor[traffic.Settings](), ts.Properties)

	wafProp := unmarshalSchema("TrafficSettings.waf", ts.Properties["waf"])
	if !slices.Contains(wafProp.Enum, "challenge") {
		t.Errorf("TrafficSettings.waf.enum missing \"challenge\": %v", wafProp.Enum)
	}
	rulesProp := unmarshalSchema("TrafficSettings.rules", ts.Properties["rules"])
	if rulesProp.MaxItems != 64 {
		t.Errorf("TrafficSettings.rules.maxItems = %d, want 64", rulesProp.MaxItems)
	}
	wafExProp := unmarshalSchema("TrafficSettings.wafExceptions", ts.Properties["wafExceptions"])
	wafExItem := unmarshalSchema("TrafficSettings.wafExceptions.items", wafExProp.Items)
	assertStructSchemaParity(t, "TrafficSettings.wafExceptions.items", reflect.TypeFor[traffic.WAFException](), wafExItem.Properties)

	rateRulesProp := unmarshalSchema("TrafficSettings.rateRules", ts.Properties["rateRules"])
	rateRulesItem := unmarshalSchema("TrafficSettings.rateRules.items", rateRulesProp.Items)
	assertStructSchemaParity(t, "TrafficSettings.rateRules.items", reflect.TypeFor[traffic.RateRule](), rateRulesItem.Properties)

	// 2. /traffic/bans GET item parity with state.Ban and POST actions/responses.
	var bansGet struct {
		Responses map[string]struct {
			Content map[string]struct {
				Schema json.RawMessage `json:"schema"`
			} `json:"content"`
		} `json:"responses"`
	}
	if err := json.Unmarshal(paths["/traffic/bans"]["get"], &bansGet); err != nil {
		t.Fatalf("/traffic/bans GET: %v", err)
	}
	bansList := unmarshalSchema("/traffic/bans GET 200", bansGet.Responses["200"].Content["application/json"].Schema)
	banItem := unmarshalSchema("/traffic/bans GET 200 items", bansList.Items)
	assertStructSchemaParity(t, "/traffic/bans GET items", reflect.TypeFor[state.Ban](), banItem.Properties)

	var bansPost struct {
		RequestBody struct {
			Content map[string]struct {
				Schema json.RawMessage `json:"schema"`
			} `json:"content"`
		} `json:"requestBody"`
		Responses map[string]json.RawMessage `json:"responses"`
	}
	if err := json.Unmarshal(paths["/traffic/bans"]["post"], &bansPost); err != nil {
		t.Fatalf("/traffic/bans POST: %v", err)
	}
	if bansPost.Responses["200"] == nil || bansPost.Responses["204"] == nil {
		t.Errorf("/traffic/bans POST must document both 200 and 204 responses")
	}
	bansPostBody := unmarshalSchema("/traffic/bans POST requestBody", bansPost.RequestBody.Content["application/json"].Schema)
	for _, field := range []string{"action", "id", "ids", "environment", "app", "ruleId", "address", "minutes", "reason"} {
		if _, ok := bansPostBody.Properties[field]; !ok {
			t.Errorf("/traffic/bans POST requestBody missing property %q", field)
		}
	}
	banAction := unmarshalSchema("/traffic/bans POST action", bansPostBody.Properties["action"])
	for _, act := range []string{"unban", "bulk_unban", "flush", "ban"} {
		if !slices.Contains(banAction.Enum, act) {
			t.Errorf("/traffic/bans POST action.enum missing %q: %v", act, banAction.Enum)
		}
	}

	// 3. /traffic/analytics GET parity with traffic.Counts in total, minutes[], and apps{}.
	var analyticsGet struct {
		Responses map[string]struct {
			Content map[string]struct {
				Schema json.RawMessage `json:"schema"`
			} `json:"content"`
		} `json:"responses"`
	}
	if err := json.Unmarshal(paths["/traffic/analytics"]["get"], &analyticsGet); err != nil {
		t.Fatalf("/traffic/analytics GET: %v", err)
	}
	analyticsBody := unmarshalSchema("/traffic/analytics GET 200", analyticsGet.Responses["200"].Content["application/json"].Schema)
	countsType := reflect.TypeFor[traffic.Counts]()
	assertStructSchemaParity(t, "/traffic/analytics total", countsType, unmarshalSchema("analytics.total", analyticsBody.Properties["total"]).Properties)
	minutesArr := unmarshalSchema("analytics.minutes", analyticsBody.Properties["minutes"])
	assertStructSchemaParity(t, "/traffic/analytics minutes[]", countsType, unmarshalSchema("analytics.minutes.items", minutesArr.Items).Properties)
	appsMap := unmarshalSchema("analytics.apps", analyticsBody.Properties["apps"])
	assertStructSchemaParity(t, "/traffic/analytics apps{}", countsType, unmarshalSchema("analytics.apps.additionalProperties", appsMap.AdditionalProperties).Properties)

	// 4. /traffic/simulate POST and /traffic POST sample parity with traffic.Sample and SampleCookies.
	sampleType := reflect.TypeFor[traffic.Sample]()
	for _, ep := range []string{"/traffic/simulate", "/traffic"} {
		var op struct {
			RequestBody struct {
				Content map[string]struct {
					Schema json.RawMessage `json:"schema"`
				} `json:"content"`
			} `json:"requestBody"`
		}
		if err := json.Unmarshal(paths[ep]["post"], &op); err != nil {
			t.Fatalf("%s POST: %v", ep, err)
		}
		body := unmarshalSchema(ep+" POST requestBody", op.RequestBody.Content["application/json"].Schema)
		sampleSchema := unmarshalSchema(ep+" POST sample", body.Properties["sample"])
		assertStructSchemaParity(t, ep+" POST sample", sampleType, sampleSchema.Properties)

		cookiesSchema := unmarshalSchema(ep+" POST sample.cookies", sampleSchema.Properties["cookies"])
		hasString, hasObject := false, false
		for _, variantRaw := range cookiesSchema.OneOf {
			variant := unmarshalSchema(ep+" POST sample.cookies.oneOf", variantRaw)
			if variant.Type == "string" {
				hasString = true
			}
			if variant.Type == "object" {
				hasObject = true
			}
		}
		if !hasString || !hasObject {
			t.Errorf("%s POST sample.cookies must allow both string and object", ep)
		}
	}
}
