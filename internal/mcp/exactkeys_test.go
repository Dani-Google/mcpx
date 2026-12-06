package mcp

import "testing"

func TestCheckExactKeys(t *testing.T) {
	names := []string{"jsonrpc", "id", "method", "params"}
	cases := []struct {
		name string
		in   string
		bad  bool
	}{
		{"clean", `{"jsonrpc":"2.0","id":1,"method":"x","params":{"Method":"nested ok"}}`, false},
		{"other keys any case", `{"method":"x","Foo":1,"foo":2}`, false},
		{"case variant", `{"method":"x","Method":"y"}`, true},
		{"only variant", `{"METHOD":"x"}`, true},
		{"duplicate", `{"id":1,"id":2}`, true},
		{"escaped duplicate", `{"method":"a","` + "\\u006d" + `ethod":"b"}`, true},
		{"array is not checked", `[{"Method":"x"}]`, false},
		{"invalid json is not checked", `{"method":`, false},
		{"empty", ``, false},
	}
	for _, tc := range cases {
		err := CheckExactKeys([]byte(tc.in), names...)
		if (err != nil) != tc.bad {
			t.Errorf("%s: err = %v, want bad=%v", tc.name, err, tc.bad)
		}
	}
}
