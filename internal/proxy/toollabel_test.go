package proxy_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/audit"
	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/metrics"
	"github.com/rohitgollarahalli/mcpx/internal/policy"
	"github.com/rohitgollarahalli/mcpx/internal/proxy"
	"github.com/rohitgollarahalli/mcpx/internal/stdio"
)

// labelGateway is integrityGateway with a collector the test can scrape.
func labelGateway(t *testing.T, b *callBackend, mode integrity.Mode) (*proxy.Gateway, *metrics.Collector) {
	t.Helper()
	mc := metrics.New()
	cfg := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: b.srv.URL, Transport: "http"}}, Inspection: &config.InspectionConfig{}}
	al, err := audit.New(config.AuditConfig{})
	if err != nil {
		t.Fatal(err)
	}
	sm := stdio.NewManager()
	t.Cleanup(sm.CloseAll)
	gw, err := proxy.New(cfg, policy.New(cfg.Servers, nil), al, integrity.NewStore(mode), nil, sm, mc, nil)
	if err != nil {
		t.Fatal(err)
	}
	return gw, mc
}

func scrapeTools(t *testing.T, mc *metrics.Collector) (body string, series int) {
	t.Helper()
	rec := httptest.NewRecorder()
	mc.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body = rec.Body.String()
	return body, strings.Count(body, "mcpx_tool_calls_total{")
}

func TestToolLabelBounded_Pinning(t *testing.T) {
	for _, mode := range []integrity.Mode{integrity.ModeEnforce, integrity.ModeWarn} {
		t.Run(fmt.Sprint(mode), func(t *testing.T) {
			b := newCallBackend(t, false, "read_file", "write_file")
			gw, mc := labelGateway(t, b, mode)
			listTools(t, gw)
			for i := 0; i < 2000; i++ {
				callNamed(t, gw, "up", fmt.Sprintf("made-up-%d", i))
			}
			callNamed(t, gw, "up", "read_file")
			body, series := scrapeTools(t, mc)
			// read_file allow, other deny (enforce) or other allow (warn).
			if series > 2 {
				t.Fatalf("%d series after 2000 unknown names, want at most 2:\n%s", series, body)
			}
			if !strings.Contains(body, `tool="read_file",decision="allow"} 1`) {
				t.Errorf("listed tool lost its own series:\n%s", body)
			}
			if !strings.Contains(body, `tool="other"`) {
				t.Errorf("unknown names not folded into other:\n%s", body)
			}
			if strings.Contains(body, "made-up") {
				t.Error("client-chosen name leaked into a label")
			}
		})
	}
}

func TestToolLabel_FollowsLatestToolsList(t *testing.T) {
	b := newCallBackend(t, false, "read_file", "write_file")
	gw, mc := labelGateway(t, b, integrity.ModeWarn)
	listTools(t, gw)
	callNamed(t, gw, "up", "write_file")
	b.set(toolsList("read_file"))
	listTools(t, gw)
	callNamed(t, gw, "up", "write_file")
	body, _ := scrapeTools(t, mc)
	if !strings.Contains(body, `tool="write_file",decision="allow"} 1`) || !strings.Contains(body, `tool="other",decision="allow"} 1`) {
		t.Errorf("want one call under write_file and one under other:\n%s", body)
	}
}

func TestToolLabelBounded_NoPinning(t *testing.T) {
	b := newCallBackend(t, false, "read_file")
	gw, mc := labelGateway(t, b, integrity.ModeOff)
	for i := 0; i < 1000; i++ {
		callNamed(t, gw, "up", fmt.Sprintf("made-up-%d", i))
	}
	if _, series := scrapeTools(t, mc); series > metrics.MaxToolLabelsPerServer+1 {
		t.Fatalf("%d series, want at most %d", series, metrics.MaxToolLabelsPerServer+1)
	}
}
