package tools

import (
	"fmt"
	"strings"
	"testing"
)

func TestParseGroups(t *testing.T) {
	tests := []struct {
		value string
		want  Groups
	}{
		{"data", Groups{Data: true}},
		{"ops", Groups{Ops: true}},
		{"data,ops", Groups{Data: true, Ops: true}},
		{" Data , OPS ", Groups{Data: true, Ops: true}},
		{"ops,data,ops", Groups{Data: true, Ops: true}},
		{"data,,", Groups{Data: true}},
		{",ops", Groups{Ops: true}},
		{"enterprise", Groups{Enterprise: true}},
		{"data,ops,enterprise", Groups{Data: true, Ops: true, Enterprise: true}},
		{" ENTERPRISE ,data", Groups{Data: true, Enterprise: true}},
		{"admin", Groups{Admin: true}},
		{"admin,enterprise,ops", Groups{Ops: true, Enterprise: true, Admin: true}},
	}
	for _, tt := range tests {
		got, err := ParseGroups(tt.value)
		if err != nil || got != tt.want {
			t.Errorf("ParseGroups(%q) = %+v, %v; want %+v", tt.value, got, err, tt.want)
		}
	}
}

// A value that names no group at all is refused, not read as the default:
// data can be more than was asked for ("--tools= ops" leaves ops behind as
// a separate argument). The error quotes the value (only commas and
// spaces) and says how to get the default.
func TestParseGroups_NoGroupIsRefused(t *testing.T) {
	for _, value := range []string{"", " ", ",", " , ,", "\t", ",,,"} {
		got, err := ParseGroups(value)
		if err == nil {
			t.Errorf("ParseGroups(%q) = %+v, want an error", value, got)
			continue
		}
		msg := err.Error()
		for _, want := range []string{fmt.Sprintf("%q names no tool group", value), "unset or empty for the default, data"} {
			if !strings.Contains(msg, want) {
				t.Errorf("ParseGroups(%q) error %q lacks %q", value, msg, want)
			}
		}
	}
}

// A name that is not a group is refused, naming it and the valid groups:
// a typo in an opt-in must not quietly serve less than was asked for.
func TestParseGroups_UnknownNameIsRefused(t *testing.T) {
	for _, value := range []string{"opps", "data,logs", "all", "ops, Metrics ", "enterprise-admin", "data,entreprise"} {
		got, err := ParseGroups(value)
		if err == nil {
			t.Errorf("ParseGroups(%q) = %+v, want an error", value, got)
			continue
		}
		bad := strings.TrimSpace(value[strings.LastIndex(value, ",")+1:])
		if msg := err.Error(); !strings.Contains(msg, `"`+bad+`"`) || !strings.Contains(msg, "data, ops, enterprise and admin") {
			t.Errorf("ParseGroups(%q) error %q should name %q and the valid groups", value, msg, bad)
		}
	}
}

func TestGroupsString(t *testing.T) {
	for _, tt := range []struct {
		g    Groups
		want string
	}{
		{Groups{Data: true}, "data"},
		{Groups{Ops: true}, "ops"},
		{Groups{Data: true, Ops: true}, "data,ops"},
		{Groups{Enterprise: true}, "enterprise"},
		{Groups{Data: true, Ops: true, Enterprise: true}, "data,ops,enterprise"},
		{Groups{Ops: true, Enterprise: true, Admin: true}, "ops,enterprise,admin"},
	} {
		if got := tt.g.String(); got != tt.want {
			t.Errorf("%+v.String() = %q, want %q", tt.g, got, tt.want)
		}
	}
}
