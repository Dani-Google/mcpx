package proxy

import (
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/policy"
)

// The conformance vectors in testdata/conformance are the language-neutral
// contract for the policy engine; their format is in that folder's README.
// This test runs every one against the Go reference implementation: the
// gateway's fail-closed request screening (screen) followed by
// policy.Engine.Evaluate.

const (
	vectorDir        = "../../testdata/conformance"
	minVectorCases   = 60
	vectorServerName = "s"
)

// knownCodes is the complete, frozen set of reason codes. A vector may only
// expect one of these, and each must still be spelled exactly this way: other
// implementations match on the strings. Adding a code means adding it here, in
// internal/policy/codes.go and in the README.
var knownCodes = map[policy.Code]string{
	policy.CodeReadOnly:             "read_only",
	policy.CodeToolDenied:           "tool_denied",
	policy.CodeToolNotAllowed:       "tool_not_allowed",
	policy.CodeParamsUnparseable:    "params_unparseable",
	policy.CodeArgKeyAmbiguous:      "arg_key_ambiguous",
	policy.CodeArgRequired:          "arg_required",
	policy.CodeArgNonScalar:         "arg_non_scalar",
	policy.CodeArgRuleViolated:      "arg_rule_violated",
	policy.CodeArgNumberUnsupported: "arg_number_unsupported",
	policy.CodeBatchUnsupported:     "batch_unsupported",
	policy.CodeInvalidUTF8:          "invalid_utf8",
	policy.CodeByteOrderMark:        "byte_order_mark",
	policy.CodeInvalidJSON:          "invalid_json",
	policy.CodeInvalidMessage:       "invalid_message",
	policy.CodeAmbiguousKeys:        "ambiguous_keys",
	policy.CodeInvalidID:            "invalid_id",
	policy.CodeAmbiguousParams:      "ambiguous_params",
	policy.CodeInvalidToolCall:      "invalid_tool_call",
	policy.CodeHeaderMismatch:       "header_mismatch",
	policy.CodeRequestTooLarge:      "request_too_large",
}

type vectorFile struct {
	Cases []vectorCase `yaml:"cases"`
}

type vectorCase struct {
	ID             string                    `yaml:"id"`
	Description    string                    `yaml:"description"`
	Policy         *config.Policy            `yaml:"policy"`
	Client         string                    `yaml:"client"`
	ClientPolicies map[string]*config.Policy `yaml:"client_policies"`
	Inspection     bool                      `yaml:"inspection"`
	BothModes      bool                      `yaml:"both_modes"` // run with inspection off and on; same expectation
	Request        vectorRequest             `yaml:"request"`
	Expect         vectorExpect              `yaml:"expect"`
}

type vectorRequest struct {
	Body       *string `yaml:"body"`
	BodyHex    *string `yaml:"body_hex"`
	BodyBase64 *string `yaml:"body_base64"`
	// Headers are request headers the decision depends on, name -> value.
	Headers map[string]string `yaml:"headers"`
}

func (r vectorRequest) header() http.Header {
	h := http.Header{}
	for k, v := range r.Headers {
		h.Set(k, v)
	}
	return h
}

type vectorExpect struct {
	Decision string `yaml:"decision"`
	Code     string `yaml:"code"`
	RPCCode  int    `yaml:"rpc_code"`
}

func (r vectorRequest) bytes() ([]byte, error) {
	n := 0
	var out []byte
	var err error
	if r.Body != nil {
		n++
		out = []byte(*r.Body)
	}
	if r.BodyHex != nil {
		n++
		out, err = hex.DecodeString(*r.BodyHex)
	}
	if r.BodyBase64 != nil {
		n++
		out, err = base64.StdEncoding.DecodeString(*r.BodyBase64)
	}
	if err != nil {
		return nil, err
	}
	if n != 1 {
		return nil, os.ErrInvalid
	}
	return out, nil
}

func loadVectors(t *testing.T) map[string][]vectorCase {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(vectorDir, "*.yaml"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no vector files in %s: %v", vectorDir, err)
	}
	sort.Strings(paths)
	all := make(map[string][]vectorCase)
	for _, p := range paths {
		raw, err := os.ReadFile(p) //nolint:gosec // fixed test fixture directory
		if err != nil {
			t.Fatal(err)
		}
		dec := yaml.NewDecoder(strings.NewReader(string(raw)))
		dec.KnownFields(true) // a typo in a vector must fail, not be ignored
		var f vectorFile
		if err := dec.Decode(&f); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		var extra yaml.Node
		if err := dec.Decode(&extra); err != io.EOF {
			t.Fatalf("%s: must hold exactly one YAML document (cases after a --- line would be skipped)", p)
		}
		if len(f.Cases) == 0 {
			t.Fatalf("%s: has no cases", p)
		}
		all[strings.TrimSuffix(filepath.Base(p), ".yaml")] = f.Cases
	}
	return all
}

func TestConformanceVectors(t *testing.T) {
	all := loadVectors(t)
	seen := map[string]bool{}
	total := 0
	for area, cases := range all {
		for _, c := range cases {
			total++
			t.Run(area+"/"+c.ID, func(t *testing.T) {
				if c.ID == "" || c.Description == "" {
					t.Fatal("case needs an id and a description")
				}
				if seen[c.ID] {
					t.Fatalf("duplicate case id %q", c.ID)
				}
				seen[c.ID] = true
				body, err := c.Request.bytes()
				if err != nil {
					t.Fatalf("request must set exactly one valid body field: %v", err)
				}
				if c.BothModes {
					if c.Inspection {
						t.Fatal("both_modes and inspection are exclusive")
					}
					for _, inspect := range []bool{false, true} {
						c := c
						c.Inspection = inspect
						name := "policy_only"
						if inspect {
							name = "inspection"
						}
						t.Run(name, func(t *testing.T) {
							runVector(t, c, body)
						})
					}
					return
				}
				runVector(t, c, body)
			})
		}
	}
	if total < minVectorCases {
		t.Errorf("%d vectors, want at least %d", total, minVectorCases)
	}
}

func runVector(t *testing.T, c vectorCase, body []byte) {
	t.Helper()
	switch c.Expect.Decision {
	case "allow", "deny", "reject":
	default:
		t.Fatalf("unknown decision %q", c.Expect.Decision)
	}
	if c.Expect.Decision == "allow" {
		if c.Expect.Code != "" || c.Expect.RPCCode != 0 {
			t.Fatal("an allow expectation must not carry a code")
		}
	} else if _, ok := knownCodes[policy.Code(c.Expect.Code)]; !ok {
		t.Fatalf("expected code %q is not a known reason code", c.Expect.Code)
	}
	if (c.Expect.Decision == "reject") != (c.Expect.RPCCode != 0) {
		t.Fatal("rpc_code is required for reject and only for reject")
	}

	servers := []config.ServerConfig{{Name: vectorServerName, Policy: c.Policy}}
	var clients map[string]config.ClientConfig
	if len(c.ClientPolicies) > 0 {
		clients = map[string]config.ClientConfig{}
		for name, p := range c.ClientPolicies {
			clients[name] = config.ClientConfig{Servers: map[string]*config.Policy{vectorServerName: p}}
		}
	}
	eng := policy.New(servers, clients)

	var gotDecision string
	var gotCode policy.Code
	var gotRPC int
	h := c.Request.header()
	req, rej := screen(body, eng.Configured(vectorServerName, c.Client) || checksMCPHeaders(h), c.Inspection)
	if rej == nil {
		rej = screenHeaders(h, body, req)
	}
	switch {
	case rej != nil:
		gotDecision, gotCode, gotRPC = "reject", rej.code, rej.rpcCode
	case req == nil:
		gotDecision = "allow" // not an MCP request: forwarded unchanged
	default:
		res := eng.Evaluate(vectorServerName, c.Client, req)
		if res.Allowed {
			gotDecision = "allow"
		} else {
			gotDecision, gotCode = "deny", res.Code
			if res.Reason == "" {
				t.Error("denial has no human-readable reason")
			}
		}
	}
	if gotDecision != c.Expect.Decision || string(gotCode) != c.Expect.Code || gotRPC != c.Expect.RPCCode {
		t.Errorf("got decision=%s code=%q rpc_code=%d; vector expects decision=%s code=%q rpc_code=%d\nbody: %q",
			gotDecision, gotCode, gotRPC, c.Expect.Decision, c.Expect.Code, c.Expect.RPCCode, body)
	}
}

// The code strings must not drift, and every code (but one) must be
// exercised by at least one vector.
func TestConformanceCodesAreStable(t *testing.T) {
	for code, want := range knownCodes {
		if string(code) != want {
			t.Errorf("reason code %q was changed from %q; codes are a stable contract", code, want)
		}
	}
	used := map[string]bool{}
	for _, cases := range loadVectors(t) {
		for _, c := range cases {
			used[c.Expect.Code] = true
		}
	}
	for code := range knownCodes {
		// params_unparseable is the policy engine's own second line of
		// defence; the gateway screens such requests first (invalid_tool_call),
		// so only a direct Evaluate caller can see it. See policy tests.
		// request_too_large is about body size, which a vector cannot carry;
		// see requestlimit_test.go.
		if code == policy.CodeParamsUnparseable || code == policy.CodeRequestTooLarge {
			continue
		}
		if !used[string(code)] {
			t.Errorf("no vector exercises reason code %q", code)
		}
	}
}
