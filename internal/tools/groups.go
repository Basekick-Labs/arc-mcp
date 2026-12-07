package tools

import (
	"fmt"
	"strings"
)

// The tool groups --tools / ARC_MCP_TOOLS can name.
const (
	// GroupData is the data tools: list_databases, list_measurements,
	// describe_measurement, query and get_sample_data. The default.
	GroupData = "data"
	// GroupOps is the operations tools, arc_health and arc_metrics. Opt-in.
	GroupOps = "ops"
	// GroupEnterprise is arc_enterprise: Arc's licence, clustering and
	// schedulers, all Enterprise features, read with any valid token. Opt-in.
	GroupEnterprise = "enterprise"
	// GroupAdmin is arc_storage: compaction, tiered storage and the
	// cluster's file manifest, which Arc serves only to an admin token.
	// Opt-in, and named for the token it needs: compaction is in Arc OSS.
	GroupAdmin = "admin"
)

// DefaultGroups is the value --tools has when nothing sets it.
const DefaultGroups = GroupData

// Groups says which tool groups the server registers.
type Groups struct {
	Data       bool
	Ops        bool
	Enterprise bool
	Admin      bool
}

// String lists the enabled groups in registration order, as --tools takes
// them: "data", "ops", "data,ops", "data,ops,enterprise" and so on.
func (g Groups) String() string {
	var names []string
	if g.Data {
		names = append(names, GroupData)
	}
	if g.Ops {
		names = append(names, GroupOps)
	}
	if g.Enterprise {
		names = append(names, GroupEnterprise)
	}
	if g.Admin {
		names = append(names, GroupAdmin)
	}
	return strings.Join(names, ",")
}

// ParseGroups reads a --tools / ARC_MCP_TOOLS value: group names separated
// by commas, with case and surrounding spaces ignored and repeats allowed.
// A name that is not a group is an error naming it and listing the valid
// ones: a typo in an opt-in is the user asking for something, and silently
// serving less would hide it. A value that names no group at all (empty,
// blank, only commas) is an error too: the default, data, can be more than
// what was asked for ("--tools= ops" leaves "ops" behind as a separate
// argument and would serve the data tools instead). An unset or empty
// ARC_MCP_TOOLS never reaches here: main reads it as unset, the default.
func ParseGroups(value string) (Groups, error) {
	var g Groups
	names := 0
	for _, item := range strings.Split(value, ",") {
		name := strings.ToLower(strings.TrimSpace(item))
		switch name {
		case "":
			continue
		case GroupData:
			g.Data = true
		case GroupOps:
			g.Ops = true
		case GroupEnterprise:
			g.Enterprise = true
		case GroupAdmin:
			g.Admin = true
		default:
			return Groups{}, fmt.Errorf("unknown tool group %q in --tools/ARC_MCP_TOOLS; the groups are %s, %s, %s and %s", strings.TrimSpace(item), GroupData, GroupOps, GroupEnterprise, GroupAdmin)
		}
		names++
	}
	if names == 0 {
		return Groups{}, fmt.Errorf("--tools/ARC_MCP_TOOLS %q names no tool group: name at least one (-h lists them), or leave --tools out and ARC_MCP_TOOLS unset or empty for the default, %s", value, DefaultGroups)
	}
	return g, nil
}
