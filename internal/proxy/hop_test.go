package proxy

import (
	"net/http"
	"testing"
)

func TestDropClientHopHeaders(t *testing.T) {
	cases := []struct {
		name     string
		conn     []string
		wantConn string
		gone     []string
		kept     []string
	}{
		{"no connection header", nil, "", []string{"Upgrade"}, []string{"Authorization", "X-Secret"}},
		{"named headers removed", []string{"Authorization, X-Secret"}, "", []string{"Authorization", "X-Secret"}, []string{"X-Other"}},
		{"options kept, upgrade refused", []string{"keep-alive, Upgrade, X-Secret"}, "keep-alive", []string{"X-Secret", "Upgrade"}, []string{"Authorization"}},
		{"several header lines, odd spacing and case", []string{" authorization ,", "CLOSE"}, "CLOSE", []string{"Authorization"}, []string{"X-Secret"}},
		{"empty tokens only", []string{" , ,"}, "", nil, []string{"Authorization"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := http.Header{}
			for _, k := range []string{"Authorization", "X-Secret", "X-Other", "Upgrade"} {
				h.Set(k, "v")
			}
			for _, v := range c.conn {
				h.Add("Connection", v)
			}
			dropClientHopHeaders(h)
			if got := h.Get("Connection"); got != c.wantConn {
				t.Errorf("Connection = %q, want %q", got, c.wantConn)
			}
			for _, k := range c.gone {
				if h.Get(k) != "" {
					t.Errorf("%s still present", k)
				}
			}
			for _, k := range c.kept {
				if h.Get(k) == "" {
					t.Errorf("%s was removed", k)
				}
			}
		})
	}
}
