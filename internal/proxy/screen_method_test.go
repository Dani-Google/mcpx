package proxy

import "testing"

func TestMethodKeyIsString(t *testing.T) {
	tests := []struct {
		body string
		want bool
	}{
		{`{}`, true},
		{`null`, true},
		{`{"method":null}`, false},
		{`{"method":""}`, false},
		{`{"method":5}`, false},
		{`{"method":true}`, false},
		{`{"method":[]}`, false},
		{`{"method":{}}`, false},
		{`{"method" : null }`, false},
		{`{"method":"ping"}`, true},
		{`{"method":"\u0070ing"}`, true},
		{`{"method":"\u0000"}`, false},
		{`{"method":"tools/call "}`, false},
		{`{"method":"\ttools/call"}`, false},
		{`{"method":"tools/\u007fcall"}`, false},
		{`{"method":"\u00a0ping"}`, false},
		{`{"method":"   "}`, false},
		{`{"\u006dethod":null}`, false},
		{`"x"`, true},
		{`5`, true},
	}
	for _, tc := range tests {
		if got := methodKeyIsString([]byte(tc.body)); got != tc.want {
			t.Errorf("methodKeyIsString(%s) = %v, want %v", tc.body, got, tc.want)
		}
	}
}
