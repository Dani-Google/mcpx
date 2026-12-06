package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestDispatchCommand(t *testing.T) {
	usage := func(w io.Writer) { io.WriteString(w, "USAGE-TEXT\n") }
	tests := []struct {
		name       string
		args       []string
		handled    bool
		code       int
		wantOut    string
		wantErr    string
		notInOut   string
		notInError string
	}{
		{name: "no args starts gateway", args: nil, handled: false},
		{name: "flags only starts gateway", args: []string{"-c", "x.yaml"}, handled: false},
		{name: "watch flag starts gateway", args: []string{"-watch"}, handled: false},
		{name: "double dash flag starts gateway", args: []string{"--watch-interval", "5s"}, handled: false},
		{name: "-h is left to the flag package", args: []string{"-h"}, handled: false},
		{name: "-version is left to the flag package", args: []string{"-version"}, handled: false},
		{name: "help prints usage on stdout", args: []string{"help"}, handled: true, code: 0, wantOut: "USAGE-TEXT"},
		{name: "help ignores extra words", args: []string{"help", "foo"}, handled: true, code: 0, wantOut: "USAGE-TEXT"},
		{name: "version prints version", args: []string{"version"}, handled: true, code: 0, wantOut: "mcpx "},
		{name: "unknown word exits 2", args: []string{"validate"}, handled: true, code: 2, wantErr: `unknown command "validate"`},
		{name: "typo of scan exits 2", args: []string{"scna"}, handled: true, code: 2, wantErr: `unknown command "scna"`},
		{name: "unknown shows usage on stderr", args: []string{"nope", "-c", "x"}, handled: true, code: 2, wantErr: "USAGE-TEXT", notInOut: "USAGE-TEXT"},
		{name: "empty word is unknown", args: []string{""}, handled: true, code: 2, wantErr: "unknown command"},
		{name: "config path after flag is not a command", args: []string{"-c", "scan"}, handled: false},
		{name: "lone dash is unknown", args: []string{"-"}, handled: true, code: 2, wantErr: "unknown command"},
		{name: "help scan shows scan usage", args: []string{"help", "scan"}, handled: true, code: 0, wantErr: "Usage: mcpx scan"},
		{name: "scan help exits 0", args: []string{"scan", "-h"}, handled: true, code: 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out, errb bytes.Buffer
			handled, code := dispatchCommand(tc.args, &out, &errb, usage)
			if handled != tc.handled {
				t.Fatalf("handled = %v, want %v", handled, tc.handled)
			}
			if !handled {
				return
			}
			if code != tc.code {
				t.Errorf("code = %d, want %d (stderr %q)", code, tc.code, errb.String())
			}
			if !strings.Contains(out.String(), tc.wantOut) {
				t.Errorf("stdout %q missing %q", out.String(), tc.wantOut)
			}
			if !strings.Contains(errb.String(), tc.wantErr) {
				t.Errorf("stderr %q missing %q", errb.String(), tc.wantErr)
			}
			if tc.notInOut != "" && strings.Contains(out.String(), tc.notInOut) {
				t.Errorf("stdout %q should not contain %q", out.String(), tc.notInOut)
			}
		})
	}
}

func TestUsageListsSubcommands(t *testing.T) {
	var b bytes.Buffer
	writeUsage(&b)
	for _, want := range []string{"Usage:", "Commands:", "scan", "help", "version", "Gateway flags:"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("usage missing %q:\n%s", want, b.String())
		}
	}
}

func TestRejectExtraArgs(t *testing.T) {
	usage := func(w io.Writer) { io.WriteString(w, "USAGE-TEXT\n") }
	var b bytes.Buffer
	if rejectExtraArgs(nil, &b, usage) || b.Len() != 0 {
		t.Fatal("no extra args must pass silently")
	}
	if !rejectExtraArgs([]string{"scna"}, &b, usage) {
		t.Fatal("stray word must be rejected")
	}
	if !strings.Contains(b.String(), `unexpected argument "scna"`) || !strings.Contains(b.String(), "USAGE-TEXT") {
		t.Errorf("bad message: %q", b.String())
	}
}
