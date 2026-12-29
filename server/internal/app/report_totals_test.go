package app

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

type inventedUse struct {
	Subject    int    `json:"collaborator_id"`
	Team       string `json:"team"`
	Group      string `json:"device_group"`
	Known      bool   `json:"known_device"`
	Tool       string `json:"tool"`
	Provider   string `json:"provider"`
	Model      string `json:"model"`
	Action     string `json:"action"`
	Sensitive  string `json:"sensitivity"`
	Attributed bool   `json:"attributed"`
}

type publishedCell struct {
	Name, Team, Group  *string
	Tool, Model        *string
	Provider           string
	Prompts            int
	Blocked, Sensitive *int
}

// counts says whether the published figure includes a class of uses.
func (c publishedCell) counts(class inventedUse) bool {
	matches := func(filter *string, value string) bool { return filter == nil || *filter == value }
	if c.Group != nil && !class.Known {
		return false
	}
	return matches(c.Team, class.Team) && matches(c.Group, class.Group) && matches(c.Tool, class.Tool) && matches(c.Model, class.Model)
}

type publishedTotals struct {
	Cells, Services []publishedCell
	GroupCells      []publishedCell `json:"group_cells"`
	ServiceMembers  []publishedCell `json:"service_members"`
	Breakdown       string
}

// inventedService spreads one service over a handful of people, on every axis a report
// breaks down, small enough for every possible subtraction to be tried.
func inventedService(random *rand.Rand, provider string, teams bool) []inventedUse {
	uses := []inventedUse{}
	for subject := range 2 + random.Intn(11) {
		team := fmt.Sprintf("t%d", random.Intn(3))
		if !teams {
			team = "unassigned"
		}
		for range 1 + random.Intn(2) {
			use := inventedUse{Subject: subject, Team: team, Group: fmt.Sprintf("g%d", random.Intn(3)), Known: random.Intn(8) > 0,
				Tool: fmt.Sprintf("tool%d", random.Intn(2)), Provider: provider, Model: "m", Action: "observed", Sensitive: "standard", Attributed: true}
			if !use.Known {
				use.Group = "unassigned"
			}
			if random.Intn(3) == 0 {
				use.Action = "blocked"
			}
			if random.Intn(3) == 0 {
				use.Sensitive = "sensitive"
			}
			uses = append(uses, use)
		}
	}
	return uses
}

// reconstructed reports a set of uses covering fewer than k people whose count follows
// from the published ones by adding and subtracting, or nil.
func reconstructed(uses []inventedUse, published []publishedCell, k int) []inventedUse {
	classes, order := map[inventedUse][]inventedUse{}, []inventedUse{}
	for _, use := range uses {
		class := inventedUse{Team: use.Team, Group: use.Group, Known: use.Known, Tool: use.Tool, Model: use.Model}
		if classes[class] == nil {
			order = append(order, class)
		}
		classes[class] = append(classes[class], use)
	}
	rows := [][]float64{}
	for _, cell := range published {
		row := make([]float64, len(order))
		for i, class := range order {
			if cell.counts(class) {
				row[i] = 1
			}
		}
		rows = append(rows, row)
	}
	basis, pivots := reduce(rows)
	for set := 1; set < 1<<len(order); set++ {
		chosen := []inventedUse{}
		for i, class := range order {
			if set>>i&1 == 1 {
				chosen = append(chosen, classes[class]...)
			}
		}
		if people(chosen) < k && spanned(basis, pivots, set, len(order)) {
			return chosen
		}
	}
	return nil
}

func people(uses []inventedUse) int {
	seen := map[int]bool{}
	for _, use := range uses {
		seen[use.Subject] = true
	}
	return len(seen)
}

func reduce(rows [][]float64) ([][]float64, []int) {
	basis, pivots := [][]float64{}, []int{}
	for _, row := range rows {
		row = remainder(basis, pivots, row)
		for i, value := range row {
			if value < -1e-6 || value > 1e-6 {
				for j := range row {
					row[j] /= value
				}
				basis, pivots = append(basis, row), append(pivots, i)
				break
			}
		}
	}
	return basis, pivots
}

func remainder(basis [][]float64, pivots []int, row []float64) []float64 {
	row = append([]float64{}, row...)
	for b, pivot := range pivots {
		factor := row[pivot]
		for j := range row {
			row[j] -= factor * basis[b][j]
		}
	}
	return row
}

func spanned(basis [][]float64, pivots []int, set, size int) bool {
	row := make([]float64, size)
	for i := range row {
		row[i] = float64(set >> i & 1)
	}
	for _, value := range remainder(basis, pivots, row) {
		if value < -1e-6 || value > 1e-6 {
			return false
		}
	}
	return true
}

func withCount(cells []publishedCell, count func(publishedCell) *int) []publishedCell {
	kept := []publishedCell{}
	for _, cell := range cells {
		if count(cell) != nil {
			kept = append(kept, cell)
		}
	}
	return kept
}

func only(uses []inventedUse, keep func(inventedUse) bool) []inventedUse {
	kept := []inventedUse{}
	for _, use := range uses {
		if keep(use) {
			kept = append(kept, use)
		}
	}
	return kept
}

// No sum or subtraction of what a week publishes may give back a count covering fewer
// than k people, beyond what the older cells already allow. The events are invented; the
// rules are the ones production runs.
func TestPrivacyReportTotalsResistSubtraction(t *testing.T) {
	f, _, _ := privacyFixture(t)
	seed := int64(20261229)
	if extra, e := strconv.ParseInt(os.Getenv("MILVAGO_ATTACK_SEED"), 10, 64); e == nil {
		seed = extra
	}
	for _, breakdown := range []string{"teams", "groups"} {
		t.Run(breakdown, func(t *testing.T) { attackReportTotals(t, f, breakdown, seed) })
	}
}

func attackReportTotals(t *testing.T, f *observabilityFixture, breakdown string, seed int64) {
	const k, services = 3, 1000
	random := rand.New(rand.NewSource(seed))
	all, by := []inventedUse{}, map[string][]inventedUse{}
	for i := range services {
		provider := fmt.Sprintf("s%04d", i)
		by[provider] = inventedService(random, provider, breakdown == "teams")
		all = append(all, by[provider]...)
	}
	out := publishInvented(t, f, all, k)
	if out.Breakdown != breakdown {
		t.Fatal("unexpected breakdown", out.Breakdown)
	}
	cellsOnly, totals := byProvider(out, breakdown)
	older := 0
	for provider, uses := range by {
		if resistsSubtraction(t, provider, uses, cellsOnly[provider], totals[provider], k) {
			older++
		}
	}
	// A rule that published nothing would pass the attack: it must stay useful.
	if len(out.Services) < services/3 || len(out.ServiceMembers) == 0 {
		t.Fatal("the totals withhold nearly everything", len(out.Services), len(out.ServiceMembers))
	}
	t.Logf("published %d services, %d totals by %s, %d cells; %d services already deducible from the cells", len(out.Services), len(out.ServiceMembers), breakdown, len(out.Cells)+len(out.GroupCells), older)
}

// publishInvented runs the production query over invented events.
func publishInvented(t *testing.T, f *observabilityFixture, uses []inventedUse, k int) publishedTotals {
	input, e := json.Marshal(uses)
	if e != nil {
		t.Fatal(e)
	}
	var raw []byte
	if e = f.admin.QueryRow(context.Background(), `WITH uses AS MATERIALIZED (SELECT *,1 prompts,0 responses,(action='blocked')::int blocked,(sensitivity='sensitive')::int sensitive FROM jsonb_to_recordset($2::jsonb)
 AS e(collaborator_id int,team text,device_group text,known_device boolean,tool text,provider text,model text,action text,sensitivity text,attributed boolean))`+
		reportCellsQuery(true), k, string(input)).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	var out publishedTotals
	if e = json.Unmarshal(raw, &out); e != nil {
		t.Fatal(e)
	}
	return out
}

func byProvider(out publishedTotals, breakdown string) (cellsOnly, totals map[string][]publishedCell) {
	cellsOnly, totals = map[string][]publishedCell{}, map[string][]publishedCell{}
	for _, cells := range [][]publishedCell{out.Services, out.ServiceMembers} {
		for _, cell := range cells {
			if cell.Team = cell.Name; breakdown == "groups" {
				cell.Team, cell.Group = nil, cell.Name
			}
			totals[cell.Provider] = append(totals[cell.Provider], cell)
		}
	}
	for _, cells := range [][]publishedCell{out.Cells, out.GroupCells} {
		for _, cell := range cells {
			cellsOnly[cell.Provider] = append(cellsOnly[cell.Provider], cell)
		}
	}
	return cellsOnly, totals
}

// resistsSubtraction fails on a small count the totals give away, and tells whether the
// older cells alone already did.
func resistsSubtraction(t *testing.T, provider string, uses []inventedUse, cells, totals []publishedCell, k int) (older bool) {
	if leak := reconstructed(uses, append(append([]publishedCell{}, cells...), totals...), k); leak != nil {
		if reconstructed(uses, cells, k) == nil {
			t.Fatalf("%s: a small count follows from the totals: %+v", provider, leak)
		}
		older = true
	}
	blocked := withCount(totals, func(c publishedCell) *int { return c.Blocked })
	if leak := reconstructed(only(uses, func(u inventedUse) bool { return u.Action == "blocked" }), blocked, k); leak != nil {
		t.Fatalf("%s: a small blocked count follows from the report: %+v", provider, leak)
	}
	sensitive := withCount(totals, func(c publishedCell) *int { return c.Sensitive })
	if leak := reconstructed(only(uses, func(u inventedUse) bool { return u.Sensitive == "sensitive" }), sensitive, k); leak != nil {
		t.Fatalf("%s: a small sensitive count follows from the report: %+v", provider, leak)
	}
	return older
}

// Exact totals on a week a reader can check by hand, and the bounds of `weeks`.
func TestPrivacyReportTotalsAndWeeks(t *testing.T) {
	f, _, device := privacyFixture(t)
	now := weekStart(time.Now().UTC()).Add(48 * time.Hour)
	start := weekStart(now).AddDate(0, 0, -7)
	seedPrivacyCrossBreakdown(t, f, device, start)
	ctx := context.Background()
	if _, e := f.admin.Exec(ctx, `UPDATE shadow_events SET action='blocked' WHERE provider='cross.test'`); e != nil {
		t.Fatal(e)
	}
	tx, e := tenantTx(ctx, f.a.db, f.org)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.a.buildAggregateReports(ctx, tx, f.org, now); e != nil {
		t.Fatal(e)
	}
	if e = tx.Commit(ctx); e != nil {
		t.Fatal(e)
	}
	w := f.call("GET", "/api/shadow/aggregate?weeks=1", nil, "")
	requireHTTP(t, w, 200)
	var out struct {
		Items []struct{ Report publishedTotals }
	}
	if e = json.Unmarshal(w.Body.Bytes(), &out); e != nil || len(out.Items) != 1 {
		t.Fatal("one week expected", e, w.Body.String())
	}
	found := false
	for _, cell := range out.Items[0].Report.Services {
		if cell.Provider == "cross.test" {
			found = cell.Prompts == 5 && cell.Blocked != nil && *cell.Blocked == 5 && (cell.Sensitive != nil) == (Edition == "commercial")
		}
	}
	if !found {
		t.Fatal("five people clear the threshold of the service total", w.Body.String())
	}
	if strings.Contains(w.Body.String(), `"sensitive"`) != (Edition == "commercial") {
		t.Fatal("usage sensitivity belongs to Enterprise only", w.Body.String())
	}
	for _, weeks := range []string{"", "0", "54", "-1", "1.5", "x"} {
		requireHTTP(t, f.call("GET", "/api/shadow/aggregate?weeks="+weeks, nil, ""), 400)
	}
	for breakdown, header := range map[string]string{"services": "week;provider;", "service-members": "week;name;provider;"} {
		export := reportExportFixture(t, f, breakdown)
		if !strings.Contains(export.Body.String(), header) || strings.Contains(export.Body.String(), "sensitive") != (Edition == "commercial") {
			t.Fatal("unexpected export", breakdown, export.Body.String())
		}
	}
	if !strings.Contains(reportExportFixture(t, f, "services").Body.String(), "cross.test;5;0;5") {
		t.Fatal("the export must carry the page's figures")
	}
}

func reportExportFixture(t *testing.T, f *observabilityFixture, breakdown string) *httptest.ResponseRecorder {
	t.Helper()
	w := f.call("GET", "/api/reports/export?breakdown="+breakdown, nil, "")
	requireHTTP(t, w, 200)
	return w
}
