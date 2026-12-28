package telemetry

import (
	"time"

	common "go.opentelemetry.io/proto/otlp/common/v1"
	logs "go.opentelemetry.io/proto/otlp/logs/v1"
	metrics "go.opentelemetry.io/proto/otlp/metrics/v1"
	resource "go.opentelemetry.io/proto/otlp/resource/v1"
	trace "go.opentelemetry.io/proto/otlp/trace/v1"
)

func text(s string) *common.AnyValue {
	return &common.AnyValue{Value: &common.AnyValue_StringValue{StringValue: s}}
}
func attr(k, v string) *common.KeyValue { return &common.KeyValue{Key: k, Value: text(v)} }
func labels(env, app string, status int) []*common.KeyValue {
	var result []*common.KeyValue
	if env != "" {
		result = append(result, attr("environment", env))
	}
	if app != "" {
		result = append(result, attr("application", app))
	}
	if status > 0 {
		result = append(result, &common.KeyValue{Key: "http.response.status_code", Value: &common.AnyValue{Value: &common.AnyValue_IntValue{IntValue: int64(status)}}})
	}
	return result
}

var service = &resource.Resource{Attributes: []*common.KeyValue{attr("service.name", "neosco-launcher")}}
var browserService = &resource.Resource{Attributes: []*common.KeyValue{attr("service.name", "neosco-launcher-browser"), attr("service.namespace", "neosco-launcher")}}
var scope = &common.InstrumentationScope{Name: "neosco-launcher"}
var browserScope = &common.InstrumentationScope{Name: "neosco-launcher-browser"}
var started = uint64(time.Now().UnixNano())

func browserAttributes(event rumEvent) []*common.KeyValue {
	attributes := []*common.KeyValue{
		attr("browser.session.id", event.session),
		attr("browser.event.kind", event.kind),
		attr("browser.name", event.name),
	}
	if event.detail != "" {
		attributes = append(attributes, attr("browser.detail", event.detail))
	}
	if event.value != 0 || event.kind == "web_vital" {
		attributes = append(attributes, &common.KeyValue{Key: "browser.value", Value: &common.AnyValue{Value: &common.AnyValue_DoubleValue{DoubleValue: event.value}}})
	}
	if event.status > 0 {
		attributes = append(attributes, &common.KeyValue{Key: "browser.status", Value: &common.AnyValue{Value: &common.AnyValue_IntValue{IntValue: int64(event.status)}}})
	}
	if event.duration > 0 {
		attributes = append(attributes, &common.KeyValue{Key: "browser.duration_ms", Value: &common.AnyValue{Value: &common.AnyValue_DoubleValue{DoubleValue: event.duration}}})
	}
	return attributes
}

// The OTLP data messages use the same field 1 resource lists as export requests.
func metricsData(points []Point) *metrics.MetricsData {
	now := uint64(time.Now().UnixNano())
	group := &metrics.ScopeMetrics{Scope: scope}
	families := map[string]*metrics.Metric{}
	for _, p := range points {
		m := families[p.Name]
		if m == nil {
			m = &metrics.Metric{Name: p.Name}
			if p.Counter {
				m.Data = &metrics.Metric_Sum{Sum: &metrics.Sum{IsMonotonic: true, AggregationTemporality: metrics.AggregationTemporality_AGGREGATION_TEMPORALITY_CUMULATIVE}}
			} else {
				m.Data = &metrics.Metric_Gauge{Gauge: &metrics.Gauge{}}
			}
			families[p.Name] = m
			group.Metrics = append(group.Metrics, m)
		}
		attrs := labels(p.Environment, p.App, 0)
		for _, l := range p.Labels {
			if l.Key != "" && l.Value != "" {
				attrs = append(attrs, attr(l.Key, l.Value))
			}
		}
		value := &metrics.NumberDataPoint{Attributes: attrs, TimeUnixNano: now, Value: &metrics.NumberDataPoint_AsDouble{AsDouble: p.Value}}
		if sum := m.GetSum(); sum != nil {
			value.StartTimeUnixNano = started
			sum.DataPoints = append(sum.DataPoints, value)
		} else {
			g := m.GetGauge()
			g.DataPoints = append(g.DataPoints, value)
		}
	}
	return &metrics.MetricsData{ResourceMetrics: []*metrics.ResourceMetrics{{Resource: service, ScopeMetrics: []*metrics.ScopeMetrics{group}}}}
}
func traceData(events []event, rum []rumEvent) *trace.TracesData {
	data := &trace.TracesData{}
	if len(events) > 0 {
		group := &trace.ScopeSpans{Scope: scope}
		for _, v := range events {
			span := &trace.Span{TraceId: v.trace, SpanId: v.span, ParentSpanId: v.parent, Name: v.name, Kind: trace.Span_SPAN_KIND_INTERNAL, StartTimeUnixNano: v.start, EndTimeUnixNano: v.end, Attributes: labels(v.env, v.app, v.status)}
			if v.name == "http.request" {
				span.Kind = trace.Span_SPAN_KIND_SERVER
			}
			if v.failed {
				span.Status = &trace.Status{Code: trace.Status_STATUS_CODE_ERROR}
			}
			group.Spans = append(group.Spans, span)
		}
		data.ResourceSpans = append(data.ResourceSpans, &trace.ResourceSpans{Resource: service, ScopeSpans: []*trace.ScopeSpans{group}})
	}
	if len(rum) > 0 {
		group := &trace.ScopeSpans{Scope: browserScope}
		for _, event := range rum {
			span := &trace.Span{TraceId: event.trace, SpanId: event.span, Name: "rum." + event.kind, Kind: trace.Span_SPAN_KIND_INTERNAL, StartTimeUnixNano: event.start, EndTimeUnixNano: event.end, Attributes: browserAttributes(event)}
			if event.kind == "request" {
				span.Kind = trace.Span_SPAN_KIND_CLIENT
			}
			if event.kind == "error" || event.status >= 400 {
				span.Status = &trace.Status{Code: trace.Status_STATUS_CODE_ERROR}
			}
			group.Spans = append(group.Spans, span)
		}
		data.ResourceSpans = append(data.ResourceSpans, &trace.ResourceSpans{Resource: browserService, ScopeSpans: []*trace.ScopeSpans{group}})
	}
	return data
}
func securityAttributes(ev SecurityEvent) []*common.KeyValue {
	attributes := labels(ev.Environment, ev.App, ev.Status)
	attributes = append(attributes, attr("security.action", ev.Action))
	if ev.Stage != "" {
		attributes = append(attributes, attr("security.stage", ev.Stage))
	}
	if ev.Reason != "" {
		attributes = append(attributes, attr("security.reason", ev.Reason))
	}
	if ev.ClientHash != "" {
		attributes = append(attributes, attr("security.client_hash", ev.ClientHash))
	}
	if ev.Method != "" {
		attributes = append(attributes, attr("http.request.method", ev.Method))
	}
	if ev.Path != "" {
		attributes = append(attributes, attr("url.path", ev.Path))
	}
	if ev.Host != "" {
		attributes = append(attributes, attr("server.address", ev.Host))
	}
	if ev.Country != "" {
		attributes = append(attributes, attr("geo.country", ev.Country))
	}
	if ev.Score > 0 {
		attributes = append(attributes, &common.KeyValue{Key: "security.score", Value: &common.AnyValue{Value: &common.AnyValue_IntValue{IntValue: int64(ev.Score)}}})
	}
	if ev.Threshold > 0 {
		attributes = append(attributes, &common.KeyValue{Key: "security.threshold", Value: &common.AnyValue{Value: &common.AnyValue_IntValue{IntValue: int64(ev.Threshold)}}})
	}
	if len(ev.Matches) > 0 {
		ruleIDs := make([]*common.AnyValue, 0, len(ev.Matches))
		matchEntries := make([]*common.AnyValue, 0, len(ev.Matches))
		for _, m := range ev.Matches {
			ruleIDs = append(ruleIDs, text(m.ID))
			entry := m.ID
			if m.Target != "" {
				entry += ":" + m.Target
			}
			matchEntries = append(matchEntries, text(entry))
		}
		attributes = append(attributes,
			&common.KeyValue{Key: "security.rule_ids", Value: &common.AnyValue{Value: &common.AnyValue_ArrayValue{ArrayValue: &common.ArrayValue{Values: ruleIDs}}}},
			&common.KeyValue{Key: "security.matches", Value: &common.AnyValue{Value: &common.AnyValue_ArrayValue{ArrayValue: &common.ArrayValue{Values: matchEntries}}}},
		)
	}
	return attributes
}

func logData(events []event, rum []rumEvent, sec []SecurityEvent, level string) *logs.LogsData {
	data := &logs.LogsData{}
	group := &logs.ScopeLogs{Scope: scope}
	for _, v := range events {
		if !v.failed && level == "error" {
			continue
		}
		record := &logs.LogRecord{TimeUnixNano: v.end, TraceId: v.trace, SpanId: v.span, Body: text(v.name), SeverityNumber: logs.SeverityNumber_SEVERITY_NUMBER_INFO, SeverityText: "INFO", Attributes: labels(v.env, v.app, v.status)}
		if v.failed {
			record.SeverityText = "ERROR"
			record.SeverityNumber = logs.SeverityNumber_SEVERITY_NUMBER_ERROR
		}
		group.LogRecords = append(group.LogRecords, record)
	}
	for _, ev := range sec {
		sevNum := logs.SeverityNumber_SEVERITY_NUMBER_WARN
		sevText := "WARN"
		if ev.Action == "blocked" {
			sevNum = logs.SeverityNumber_SEVERITY_NUMBER_ERROR
			sevText = "ERROR"
		}
		record := &logs.LogRecord{
			TimeUnixNano:   uint64(ev.At.UnixNano()),
			Body:           text("security." + ev.Action),
			SeverityNumber: sevNum,
			SeverityText:   sevText,
			Attributes:     securityAttributes(ev),
		}
		group.LogRecords = append(group.LogRecords, record)
	}
	if len(group.LogRecords) > 0 {
		data.ResourceLogs = append(data.ResourceLogs, &logs.ResourceLogs{Resource: service, ScopeLogs: []*logs.ScopeLogs{group}})
	}
	browserGroup := &logs.ScopeLogs{Scope: browserScope}
	for _, event := range rum {
		if event.kind != "error" && event.status < 400 {
			continue
		}
		record := &logs.LogRecord{TimeUnixNano: event.end, TraceId: event.trace, SpanId: event.span, Body: text("rum." + event.kind), SeverityNumber: logs.SeverityNumber_SEVERITY_NUMBER_ERROR, SeverityText: "ERROR", Attributes: browserAttributes(event)}
		browserGroup.LogRecords = append(browserGroup.LogRecords, record)
	}
	if len(browserGroup.LogRecords) > 0 {
		data.ResourceLogs = append(data.ResourceLogs, &logs.ResourceLogs{Resource: browserService, ScopeLogs: []*logs.ScopeLogs{browserGroup}})
	}
	if len(data.ResourceLogs) == 0 {
		return nil
	}
	return data
}
