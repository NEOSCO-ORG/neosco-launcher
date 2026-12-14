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
var scope = &common.InstrumentationScope{Name: "neosco-launcher"}
var started = uint64(time.Now().UnixNano())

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
		value := &metrics.NumberDataPoint{Attributes: labels(p.Environment, p.App, 0), TimeUnixNano: now, Value: &metrics.NumberDataPoint_AsDouble{AsDouble: p.Value}}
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
func traceData(events []event) *trace.TracesData {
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
	return &trace.TracesData{ResourceSpans: []*trace.ResourceSpans{{Resource: service, ScopeSpans: []*trace.ScopeSpans{group}}}}
}
func logData(events []event, level string) *logs.LogsData {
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
	if len(group.LogRecords) == 0 {
		return nil
	}
	return &logs.LogsData{ResourceLogs: []*logs.ResourceLogs{{Resource: service, ScopeLogs: []*logs.ScopeLogs{group}}}}
}
