package hosting

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMetricsPreserveStreaming(t *testing.T) {
	c := counters{}
	recorder := httptest.NewRecorder()
	w, done := c.begin(recorder, "/lab/site/")
	if c.apps["/lab/site/"].InFlight != 1 {
		t.Fatal("request not counted")
	}
	w.WriteHeader(503)
	if err := http.NewResponseController(w).Flush(); err != nil || !recorder.Flushed {
		t.Fatal("flush lost", err)
	}
	done()
	totals := c.apps["/lab/site/"]
	if totals.Requests != 1 || totals.InFlight != 0 || totals.ServerErrors != 1 {
		t.Fatal(totals)
	}
}
