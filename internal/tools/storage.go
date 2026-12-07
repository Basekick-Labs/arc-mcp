package tools

import (
	"cmp"
	"context"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/basekick-labs/arc-mcp/internal/arc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// arc_storage (group admin, opt-in through --tools) reads compaction, tiered
// storage and the cluster's file manifest. Arc serves every route it reads
// only to a token with the admin permission (tiered storage since 26.02.2,
// compaction since 26.09.3, the file manifest since it appeared in 26.05.1).
// Each call is one GET to a
// constant path: ids never go into a path (Arc's router does not unescape
// one).

// storageView is one view: its route, the list in Arc's answer that is cut
// to fit (newest first kept when the list is oldest first), and what Arc's
// own 404 for the route (Fiber's "Cannot GET") means there.
type storageView struct {
	route         string
	list          string
	oldestFirst   bool
	notServed     string // state for Arc's 404
	notServedText string
}

const (
	compactionOff = "Compaction is off on the answering node (compaction.enabled=false in Arc's configuration)."
	tieringOff    = "This Arc does not serve tiered storage: it is not enabled (tiered_storage.enabled), or was not licensed, when Arc started, or failed to start (see Arc's log)."
)

var (
	storageViewNames = []string{"compaction_status", "compaction_stats", "compaction_candidates", "compaction_history", "tiering_status", "tiering_stats", "tiering_files", "tiering_policies", "cluster_files"}
	storageViews     = map[string]storageView{
		"compaction_status":     {route: "/api/v1/compaction/status", notServed: stateNotEnabled, notServedText: compactionOff},
		"compaction_stats":      {route: "/api/v1/compaction/stats", list: "recent_jobs", oldestFirst: true, notServed: stateNotEnabled, notServedText: compactionOff},
		"compaction_candidates": {route: "/api/v1/compaction/candidates", list: "candidates", notServed: stateNotEnabled, notServedText: compactionOff},
		"compaction_history":    {route: "/api/v1/compaction/history", list: "recent_jobs", oldestFirst: true, notServed: stateNotEnabled, notServedText: compactionOff},
		"tiering_status":        {route: "/api/v1/tiering/status", notServed: stateNotServed, notServedText: tieringOff},
		"tiering_stats":         {route: "/api/v1/tiering/stats", list: "recent_migrations", notServed: stateNotServed, notServedText: tieringOff},
		"tiering_files":         {route: "/api/v1/tiering/files", list: "files", notServed: stateNotServed, notServedText: tieringOff},
		"tiering_policies":      {route: "/api/v1/tiering/policies", list: "policies", notServed: stateNotServed, notServedText: tieringOff},
		"cluster_files":         {route: "/api/v1/cluster/files", list: "files", notServed: stateNotServed, notServedText: "This Arc does not serve /api/v1/cluster/files (Arc serves it since 26.05.1, and pages it since 26.06.2)."},
	}
	// storageArgViews says which views take which argument.
	storageArgViews = map[string][]string{
		"database": {"tiering_files", "tiering_policies", "cluster_files"},
		"tier":     {"tiering_files"},
		"limit":    {"compaction_candidates", "compaction_history", "tiering_files", "tiering_policies", "cluster_files"},
		"cursor":   {"cluster_files"},
		"cycle_id": {"compaction_history"},
	}
)

const (
	// stateNeedsAdmin is Arc's 403 for a token without the admin permission.
	stateNeedsAdmin = "needs_admin"
	// maxStorageLimit bounds limit; Arc takes up to 10000 on cluster_files
	// and turns anything above into 1000.
	maxStorageLimit = 1000
	// defaultStorageLimit is limit when none is given.
	defaultStorageLimit = 100
	// maxHistoryLimit is Arc's own cap on compaction history (main).
	maxHistoryLimit = 100
	// maxTextRunes caps every string in Arc's answer (error texts, reasons).
	maxTextRunes = 500
	// maxCursorLen bounds cursor, a manifest path: Arc's own bound on one
	// (MaxManifestPathLen), so arc-mcp accepts back every next_cursor Arc or
	// arc-mcp issues. Arc itself refuses (HTTP 431) a request line plus
	// headers over its 4 KiB read buffer, so a path above about 3.5 KB still
	// ends the walk, at Arc.
	maxCursorLen = 4096
)

// databaseName is Arc's rule for a database name (isValidDatabaseName).
var databaseName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)

// StorageArgs is the input for arc_storage. Zero and "" stand for "not
// given", as clients that send every field send them.
type StorageArgs struct {
	View     string `json:"view"`
	Database string `json:"database,omitempty"`
	Tier     string `json:"tier,omitempty"`
	Limit    int    `json:"limit,omitempty"`
	Cursor   string `json:"cursor,omitempty"`
	CycleID  int64  `json:"cycle_id,omitempty"`
}

// StorageResult is arc_storage's answer.
type StorageResult struct {
	View                   string `json:"view"`
	State                  string `json:"state" jsonschema:"active, not_enabled, not_licensed, not_served (Arc does not serve the route) or needs_admin (the token lacks admin)."`
	Reason                 string `json:"reason,omitempty"`
	Data                   any    `json:"data,omitempty" jsonschema:"Arc's answer, numbers exact, strings capped at 500 characters; the listed items cut to fit. tiering_policies: sorted, filtered and reduced by arc-mcp (no count; unknown ids and times and withheld names left out)."`
	Returned               *int   `json:"returned,omitempty" jsonschema:"The items in data's list."`
	Total                  *int   `json:"total,omitempty" jsonschema:"compaction_candidates: Arc's count of every candidate. tiering_policies: the policies that match, before limit and the size limit."`
	Truncated              bool   `json:"truncated,omitempty" jsonschema:"Items left out to fit limit or the size limit."`
	Complete               *bool  `json:"complete,omitempty" jsonschema:"tiering_files, tiering_policies, cluster_files: whether this answer holds every matching file or policy (cluster_files: false while next_cursor is set)."`
	NextCursor             string `json:"next_cursor,omitempty" jsonschema:"cluster_files: pass as cursor for the next page, even when this page is empty."`
	TierFilterIgnoredByArc bool   `json:"tier_filter_ignored_by_arc,omitempty"`
}

var storageOutputSchema = mustSchema[StorageResult]()

func storageInputSchema() map[string]any {
	only := func(arg string) string { return "View " + orList(storageArgViews[arg]) + " only: " }
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"view":     map[string]any{"type": "string", "description": "What to read: " + orList(storageViewNames) + ".", "enum": storageViewNames},
			"database": map[string]any{"type": "string", "description": only("database") + "only this database's files (tiering_policies: its policy).", "maxLength": 64},
			"tier":     map[string]any{"type": "string", "description": only("tier") + "only files in this tier (empty: both).", "enum": []string{"", "hot", "cold"}},
			"limit":    map[string]any{"type": "integer", "description": only("limit") + "at most this many items (0: 100; compaction_history: 10, at most 100).", "minimum": 0, "maximum": maxStorageLimit},
			"cursor":   map[string]any{"type": "string", "description": only("cursor") + "the next_cursor of the previous page (empty: the first page).", "maxLength": maxCursorLen},
			"cycle_id": map[string]any{"type": "integer", "description": only("cycle_id") + "only this compaction cycle's jobs (0: every cycle).", "minimum": 0},
		},
		"required":             []string{"view"},
		"additionalProperties": false,
	}
}

// checkStorageArgs is the handler's own check of the schema, plus which view
// takes which argument; "" when args are valid.
func checkStorageArgs(a StorageArgs) string {
	if _, ok := storageViews[a.View]; !ok {
		return "view must be one of " + orList(storageViewNames)
	}
	for _, g := range []struct {
		arg   string
		given bool
	}{{"database", a.Database != ""}, {"tier", a.Tier != ""}, {"limit", a.Limit != 0}, {"cursor", a.Cursor != ""}, {"cycle_id", a.CycleID != 0}} {
		if g.given && !slices.Contains(storageArgViews[g.arg], a.View) {
			return g.arg + " applies only to view " + orList(storageArgViews[g.arg])
		}
	}
	switch {
	case a.Database != "" && !databaseName.MatchString(a.Database):
		return "database must be a letter followed by up to 63 letters, digits, underscores or hyphens"
	case a.Tier != "" && a.Tier != "hot" && a.Tier != "cold":
		return "tier must be hot or cold"
	case a.Limit < 0 || a.Limit > maxStorageLimit:
		return "limit must be 0 to " + strconv.Itoa(maxStorageLimit)
	case a.View == "compaction_history" && a.Limit > maxHistoryLimit:
		return "limit must be at most 100 for compaction_history"
	case len(a.Cursor) > maxCursorLen || strings.ContainsFunc(a.Cursor, unicode.IsControl):
		return "cursor must be a next_cursor from a previous answer"
	case a.CycleID < 0:
		return "cycle_id must be positive"
	}
	return ""
}

// RegisterStorage registers arc_storage.
func RegisterStorage(server *mcp.Server, client *arc.Client, maxResponseChars int) {
	mcp.AddTool(server, &mcp.Tool{
		Name:         "arc_storage",
		Title:        "Read Arc storage maintenance",
		OutputSchema: storageOutputSchema,
		Annotations:  readOnly("Read Arc storage maintenance"),
		Description: "Read Arc's storage maintenance (needs an Arc token with the admin permission). view: " +
			"compaction_status, compaction_stats, compaction_candidates (partitions waiting; Arc lists storage to answer), compaction_history (recent jobs, oldest first; cycle_id filters), " +
			"tiering_status, tiering_stats, tiering_files (database and tier filter it), " +
			"tiering_policies (the per-database tiering policies, sorted by database; limit stops at 1000 with no cursor, and database finds any one by name; " +
			"hot_max_age_days null means the default of the node that applies it, which arc-mcp does not read: Arc reports it per database at /api/v1/tiering/policies/<database>/effective; " +
			"Arc keeps a policy after its database is deleted; a name outside Arc's rule for naming a new database (a letter, then up to 63 letters, digits, _ or -) (this includes an edge-sync hub's spoke namespaces that break it, with a dot, a space or a leading digit) is withheld: database_withheld true, and database cannot find it), " +
			"cluster_files (the cluster's file manifest, a page at a time on Arc 26.06.2 and later). " +
			"Each answer has a state: active, not_enabled, not_licensed, not_served or needs_admin; these are results to report, not failures. " +
			"Compaction and tiering are the answering node's own (compaction runs on the node holding the compactor lease), " +
			"except tiering_policies on Arc 27.01.1 and later: once a cluster has adopted its tiering policies (arc_enterprise's cluster view, if served, shows cluster_policies.kinds.tiering.seeded true, unless cluster_policies is listed in omitted to fit the response size), every node answers with the cluster-wide ones. " +
			"cluster_files is costly for Arc: a first page (no cursor) can sort every manifest key, and a database filter reads and sorts all that database's files on every page. " +
			"To read more, pass next_cursor as cursor; do not request the first page again. An empty page with next_cursor is not the end.",
		InputSchema: storageInputSchema(),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args StorageArgs) (out *mcp.CallToolResult, _ any, _ error) {
		defer RecoverToolPanic(&out)
		if msg := checkStorageArgs(args); msg != "" {
			return invalidArgument(msg), nil, nil
		}
		if t := client.Timeout(); t > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, t)
			defer cancel()
		}
		res, text, failed := readStorage(ctx, client, args, maxResponseChars)
		if failed != "" {
			return opsError(failed), nil, nil
		}
		return opsResult(res, text), nil, nil
	})
}

// storageQuery is the query string for args: limit always on the views
// whose Arc route reads one, as Arc otherwise answers every item
// (cluster_files: the whole manifest). compaction_candidates' route reads
// none: its limit cuts Arc's answer here.
func storageQuery(a StorageArgs) url.Values {
	q := url.Values{}
	limit := a.Limit
	if limit == 0 {
		limit = defaultStorageLimit
		if a.View == "compaction_history" {
			limit = 10
		}
	}
	switch a.View {
	case "compaction_history":
		q.Set("limit", strconv.Itoa(limit))
		if a.CycleID > 0 {
			q.Set("cycle_id", strconv.FormatInt(a.CycleID, 10))
		}
	case "tiering_files", "cluster_files":
		q.Set("limit", strconv.Itoa(limit))
		if a.Database != "" {
			q.Set("database", a.Database)
		}
		if a.Tier != "" {
			q.Set("tier", a.Tier)
		}
		if a.Cursor != "" {
			q.Set("cursor", a.Cursor)
		}
	}
	return q
}

func storageLimit(a StorageArgs) int {
	if a.Limit > 0 {
		return a.Limit
	}
	if a.View == "compaction_history" {
		return 10
	}
	return defaultStorageLimit
}

// readStorage answers one view with one GET.
func readStorage(ctx context.Context, client *arc.Client, args StorageArgs, maxChars int) (StorageResult, string, string) {
	view := storageViews[args.View]
	res := StorageResult{View: args.View}
	plain := func(r StorageResult) (StorageResult, string, string) {
		return fitItems(r, "arc_storage", r.View, 0, nil, maxChars)
	}
	v, err := client.GetJSON(ctx, view.route, storageQuery(args))
	switch {
	case arc.NotServed(err):
		res.State, res.Reason = view.notServed, view.notServedText
		return plain(res)
	case arc.AdminRequired(err):
		res.State, res.Reason = stateNeedsAdmin, needsAdminText(client, view.route)
		return plain(res)
	case arc.LicenceRefused(err):
		res.State, res.Reason = stateNotLicensed, "Arc's licence no longer covers "+view.route+" (it lapsed after Arc started)."
		return plain(res)
	case err != nil:
		return res, "", storageErrorText(client, view.route, err)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return res, "", errNotArc.Error()
	}
	if args.View == "cluster_files" {
		if state, reason, ok := disabledState(obj); ok {
			res.State, res.Reason = state, reason
			return plain(res)
		}
	}
	res.State = stateActive
	if args.View == "tiering_policies" {
		return tieringPolicies(res, args, obj, maxChars)
	}
	data := capStrings(obj).(map[string]any)
	if args.View == "compaction_history" && args.CycleID > 0 && obj["cycle_id"] == nil {
		res.Reason = "This Arc does not filter compaction history by cycle_id (Arc releases up to 26.09.4 do not), so its unfiltered jobs are not shown. Call again without cycle_id for the latest jobs."
		return plain(res)
	}
	if view.list == "" {
		res.Data = data
		return plain(res)
	}
	items, ok := data[view.list].([]any)
	if !ok {
		if data[view.list] != nil {
			return res, "", errNotArc.Error()
		}
		items = []any{} // Arc sends null for an empty list
	}
	if args.View == "compaction_candidates" {
		if n, err := toInt(obj["count"]); err == nil {
			total := int(n)
			res.Total = &total
		}
	}
	limit := len(items)
	if slices.Contains(storageArgViews["limit"], args.View) {
		limit = min(limit, storageLimit(args))
	}
	switch args.View {
	case "tiering_files":
		return tieringFiles(res, args, data, items, maxChars)
	case "cluster_files":
		return clusterFiles(res, args, obj, data, items, maxChars)
	}
	return fitItems(res, "arc_storage", args.View, limit, func(r *StorageResult, k int) {
		d := cloneMap(data)
		if view.oldestFirst {
			d[view.list] = items[len(items)-k:]
		} else {
			d[view.list] = items[:k]
		}
		r.Data, r.Returned, r.Truncated = d, &k, k < len(items)
	}, maxChars)
}

// needsAdminText says whose Arc token lacks admin, and who can change it:
// in oauth the token is the one this server's mapping gives the user, so
// only the operator can, and signing in again does not help.
func needsAdminText(client *arc.Client, route string) string {
	switch {
	case client.MappedTokens():
		return "The Arc token this server maps the user's sign-in to lacks the admin permission, which Arc requires for " + route + ". Signing in again will not help: ask the user to have this server's operator map them to an admin token."
	case client.Passthrough():
		return "Your Arc token lacks the admin permission, which Arc requires for " + route + ". Ask the user for an admin token."
	}
	return "This server's Arc token lacks the admin permission, which Arc requires for " + route + ". Ask the user for an admin token."
}

// tieringFiles answers tiering_files. Arc up to 26.09.4 ignores tier when
// database is set, and cuts at limit before any tier filter: a file of
// another tier in the answer shows it, and arc-mcp then says so rather
// than filter what came back, which would under-report silently.
func tieringFiles(res StorageResult, args StorageArgs, data map[string]any, files []any, maxChars int) (StorageResult, string, string) {
	if args.Tier != "" && args.Database != "" {
		for _, f := range files {
			if stringField(f, "tier") != args.Tier {
				res.TierFilterIgnoredByArc = true
				res.Reason = "This Arc ignores tier when database is set (Arc releases up to 26.09.4): these are the database's files in every tier, cut at limit before any tier filter. Drop database or tier for a complete answer."
				break
			}
		}
	}
	delete(data, "count")
	limit := storageLimit(args)
	return fitItems(res, "arc_storage", res.View, len(files), func(r *StorageResult, k int) {
		d := cloneMap(data)
		d["files"] = files[:k]
		complete := !r.TierFilterIgnoredByArc && k == len(files) && len(files) < limit
		r.Data, r.Returned, r.Truncated, r.Complete = d, &k, k < len(files), &complete
	}, maxChars)
}

// tieringPolicies answers tiering_policies. Arc lists the policies from a
// map, takes no limit and has no paging: arc-mcp sorts them by database
// (ties by id), filters on database here, then cuts to limit and to fit.
//
// A policy's database is the only free text in the answer, and Arc has not
// always checked it when a policy is written. So a name outside Arc's rule
// for naming a new database (isValidDatabaseName, databaseName here) never
// reaches the model: the row says database_withheld instead. That also
// withholds names Arc does hold, such as an edge-sync hub's spoke
// namespaces (which may carry dots or spaces): showing them is not worth
// letting arbitrary text through.
//
// Arc can list a policy with id 0 and zero times (releases up to 26.09.4 do
// for one set since their last restart); those fields are dropped rather
// than shown as "created in year 1".
func tieringPolicies(res StorageResult, args StorageArgs, obj map[string]any, maxChars int) (StorageResult, string, string) {
	raw, ok := obj["policies"].([]any)
	if !ok {
		if obj["policies"] != nil {
			return res, "", errNotArc.Error()
		}
		raw = []any{} // defensive: Arc always sends a list
	}
	type policy struct {
		name         string
		id           int64
		withheld     bool
		timesUnknown bool
		row          map[string]any
	}
	all := make([]policy, 0, len(raw))
	for _, item := range raw {
		m, isObj := item.(map[string]any)
		if !isObj {
			all = append(all, policy{withheld: true, row: map[string]any{"database_withheld": true}})
			continue
		}
		p := policy{row: cloneMap(m)}
		p.id, _ = toInt(m["id"])
		if name, isStr := m["database"].(string); isStr && databaseName.MatchString(name) {
			p.name = name
		} else {
			p.withheld = true
			delete(p.row, "database")
			p.row["database_withheld"] = true
		}
		if n, err := toInt(m["id"]); err == nil && n == 0 {
			delete(p.row, "id")
		}
		for _, k := range []string{"created_at", "updated_at"} {
			if s, isStr := m[k].(string); isStr {
				if t, err := time.Parse(time.RFC3339Nano, s); err == nil && t.IsZero() {
					delete(p.row, k)
					p.timesUnknown = true
				}
			}
		}
		all = append(all, p)
	}
	slices.SortStableFunc(all, func(a, b policy) int {
		switch {
		case a.withheld != b.withheld:
			if a.withheld {
				return 1
			}
			return -1
		case a.name != b.name:
			return strings.Compare(a.name, b.name)
		}
		return cmp.Compare(a.id, b.id)
	})
	matching := all
	if args.Database != "" {
		// A withheld row's name is "", never args.Database; the check is
		// kept so the filter cannot match one if that changes.
		matching = slices.DeleteFunc(slices.Clone(all), func(p policy) bool { return p.withheld || p.name != args.Database })
	}
	withheld := 0
	for _, p := range matching {
		if p.withheld {
			withheld++
		}
	}
	rows := make([]any, len(matching))
	for i, p := range matching {
		rows[i] = capStrings(p.row)
	}
	data := cloneMap(obj)
	delete(data, "policies")
	delete(data, "count")
	data = capStrings(data).(map[string]any)
	total := len(matching)
	n := min(total, storageLimit(args))
	return fitItems(res, "arc_storage", res.View, n, func(r *StorageResult, k int) {
		var reason []string
		if args.Database != "" && total == 0 {
			reason = append(reason, "No custom policy for "+args.Database+" in this answer (which does not say whether "+args.Database+" exists): on the answering node its hot age is that node's default, which Arc reports at /api/v1/tiering/policies/"+args.Database+"/effective (not read here).")
		}
		if withheld > 0 {
			reason = append(reason, countPhrase(withheld, "matching policy (shown or cut) has", "matching policies (shown or cut) have")+" no database name arc-mcp shows: outside Arc's rule for naming a new database, or none (database_withheld). Read those on Arc directly.")
		}
		unknown := 0
		for _, p := range matching[:k] {
			if p.timesUnknown {
				unknown++
			}
		}
		if unknown > 0 {
			reason = append(reason, "Arc did not report when "+countPhrase(unknown, "of these policies was", "of these policies were")+" set (Arc releases up to 26.09.4, for example, list a policy set since their last restart without its id or times).")
		}
		d := cloneMap(data)
		d["policies"] = rows[:k]
		complete := k == total
		r.Reason, r.Data, r.Returned, r.Total, r.Truncated, r.Complete = strings.Join(reason, " "), d, &k, &total, k < total, &complete
	}, maxChars)
}

// clusterFiles answers cluster_files: a page of Arc's manifest walk. When
// arc-mcp keeps every file, next_cursor is Arc's, the only one there is for a
// page that came back empty (files removed since the walk began); when it
// drops files to fit, it is the last path kept, so the next page starts
// right after it. Arc's total is the page's size, so it becomes returned.
// Arc pages since 26.06.2, and its paged answer always carries next_cursor
// ("" at the end); an answer without it is the whole manifest, cut here to
// limit, with no cursor, since that Arc ignores one.
func clusterFiles(res StorageResult, args StorageArgs, raw, data map[string]any, files []any, maxChars int) (StorageResult, string, string) {
	arcNext, paged := raw["next_cursor"].(string)
	rawFiles, _ := raw["files"].([]any)
	if len(rawFiles) != len(files) {
		return res, "", errNotArc.Error()
	}
	for i, f := range files {
		// Batch coverage is cluster-internal; Arc's main leaves it out, and
		// this drops it from any Arc that does not.
		if m, ok := f.(map[string]any); ok {
			m = cloneMap(m)
			delete(m, "cov2")
			delete(m, "cov2_inherited")
			files[i] = m
		}
	}
	delete(data, "total")
	delete(data, "next_cursor")
	n := len(files)
	switch {
	case paged && n == 0 && arcNext != "":
		res.Reason = "This page is empty (files removed since the walk began), but the walk is not over: call again with cursor set to next_cursor."
	case !paged && n > storageLimit(args):
		n = storageLimit(args)
		res.Reason = "This Arc (before 26.06.2) does not page cluster_files: it sent the whole manifest, and these are its first files; it ignores cursor. Use database to narrow it."
	case !paged && args.Cursor != "":
		res.Reason = "This Arc (before 26.06.2) does not page cluster_files and ignores cursor: this is the whole manifest."
	}
	reason := res.Reason
	r, text, failed := fitItems(res, "arc_storage", res.View, n, func(r *StorageResult, k int) {
		r.Reason = reason
		if !paged && k < n {
			// Cut to fit the response size, whatever the reason before (a
			// cursor's "whole manifest" would then be false): with no cursor
			// to hand out, the reason is all that says more exist.
			r.Reason = "This Arc (before 26.06.2) does not page cluster_files: it sent the whole manifest, and only its first files fit the response size; it ignores cursor. Use database to narrow it."
		}
		d := cloneMap(data)
		d["files"] = files[:k]
		r.NextCursor = ""
		if paged {
			r.NextCursor = arcNext
			if k > 0 && k < len(files) {
				r.NextCursor = stringField(rawFiles[k-1], "path")
			}
		}
		complete := k == len(files) && r.NextCursor == ""
		r.Data, r.Returned, r.Truncated, r.Complete = d, &k, k < len(files), &complete
	}, maxChars)
	switch {
	case failed != "":
	case len(files) > 0 && *r.Returned == 0:
		// A page of none of Arc's files would hand back a cursor that
		// makes no progress.
		return res, "", tooSmallText("One file of Arc's cluster_files answer", maxChars)
	case paged && r.Truncated && r.NextCursor == "":
		// The last file kept has no path to resume after.
		return res, "", errNotArc.Error()
	}
	return r, text, failed
}

// capStrings is v with every string over maxTextRunes cut, in copies: Arc's
// error texts and reasons are free text.
func capStrings(v any) any {
	switch t := v.(type) {
	case string:
		if r := []rune(t); len(r) > maxTextRunes {
			return string(r[:maxTextRunes]) + "…"
		}
	case map[string]any:
		m := make(map[string]any, len(t))
		for k, x := range t {
			m[k] = capStrings(x)
		}
		return m
	case []any:
		s := make([]any, len(t))
		for i, x := range t {
			s[i] = capStrings(x)
		}
		return s
	}
	return v
}

// storageErrorText is the model's text for a failed read. Arc's admin
// refusal and licence refusal are states, so a 403 here is anything else.
func storageErrorText(client *arc.Client, route string, err error) string {
	var ae *arc.Error
	if errors.As(err, &ae) && (ae.Kind == arc.KindForbidden || ae.Kind == arc.KindScoped) {
		return "Arc refused " + route + " (HTTP 403) for a reason other than the token's admin permission or the licence (a proxy in front of Arc, say). Ask the user to check."
	}
	return enterpriseErrorText(client, route, err)
}

// countPhrase is n with the singular or plural phrase after it.
func countPhrase(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}
