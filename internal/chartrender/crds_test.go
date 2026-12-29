package chartrender

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"
)

const crdName = "accessreviewcampaigns.accessreview.krateo.io"

// renderCRDs renders the named chart and returns its CustomResourceDefinition
// documents, decoded.
func renderCRDs(t *testing.T, chart string, args ...string) []map[string]any {
	t.Helper()
	m, err := RenderChart(chart, args...)
	if errors.Is(err, ErrNoHelm) {
		if os.Getenv("CI") != "" {
			t.Fatal("helm is required in CI for the chart tests")
		}
		t.Skip("helm not on PATH")
	}
	if err != nil {
		t.Fatal(err)
	}
	var crds []map[string]any
	dec := utilyaml.NewYAMLReader(bufio.NewReader(strings.NewReader(m)))
	for {
		doc, err := dec.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		var obj map[string]any
		if err := yaml.Unmarshal(doc, &obj); err != nil {
			t.Fatal(err)
		}
		if obj["kind"] == "CustomResourceDefinition" {
			crds = append(crds, obj)
		}
	}
	return crds
}

func readRepo(t *testing.T, rel string) []byte {
	t.Helper()
	root, err := RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The CRD ships from the dedicated access-review-crds chart only (the
// installer's <name>-crds convention): from its templates/, so a release
// upgrades it, and never from the controller chart, whose crds/ directory
// Helm would install once and never upgrade.
func TestTheCRDComesOnlyFromTheCRDsChart(t *testing.T) {
	root, err := RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "helm", Chart, "crds")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("helm/%s/crds exists (err=%v): the CRD belongs to helm/%s", Chart, err, CRDsChart)
	}
	if got := renderCRDs(t, Chart, "--include-crds"); len(got) != 0 {
		t.Fatalf("the %s chart renders %d CRD(s), want none", Chart, len(got))
	}

	got := renderCRDs(t, CRDsChart)
	if len(got) != 3 {
		t.Fatalf("the %s chart renders %d CRDs, want the campaign, the decision and the audit object", CRDsChart, len(got))
	}
	// All are preserved on uninstall, and the campaign is the one compared with crds/ below.
	for _, c := range got {
		m, _ := c["metadata"].(map[string]any)
		a, _ := m["annotations"].(map[string]any)
		if a["helm.sh/resource-policy"] != "keep" {
			t.Fatalf("CRD %v annotation helm.sh/resource-policy = %v, want keep", m["name"], a["helm.sh/resource-policy"])
		}
	}
	var names []string
	idx := 0
	for i, c := range got {
		m, _ := c["metadata"].(map[string]any)
		name, _ := m["name"].(string)
		names = append(names, name)
		if name == crdName {
			idx = i
		}
	}
	slices.Sort(names)
	if want := []string{"accessreviewaudits.accessreview.krateo.io", crdName, "accessreviewdecisions.accessreview.krateo.io"}; !slices.Equal(names, want) {
		t.Fatalf("the chart renders %v, want %v", names, want)
	}
	got = []map[string]any{got[idx]}
	meta, _ := got[0]["metadata"].(map[string]any)
	if meta["name"] != crdName {
		t.Fatalf("rendered CRD %v, want %s", meta["name"], crdName)
	}
	// A templated CRD is deleted with its release; crds/ never was. keep
	// preserves that: uninstalling the chart (helm, or Krateo deleting the
	// composition) must not delete every AccessReviewCampaign with the CRD.
	ann, _ := meta["annotations"].(map[string]any)
	if ann["helm.sh/resource-policy"] != "keep" {
		t.Fatalf("CRD annotation helm.sh/resource-policy = %v, want keep", ann["helm.sh/resource-policy"])
	}

	// What the chart renders is what controller-gen generated, unchanged.
	var want map[string]any
	if err := yaml.Unmarshal(readRepo(t, "crds/accessreview.krateo.io_accessreviewcampaigns.yaml"), &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got[0], want) {
		t.Fatal("the rendered CRD differs from crds/: run 'make generate' and commit")
	}
}

// helm/access-review-crds/templates holds exactly what `make generate` writes
// to crds/, byte for byte: one source, no drift.
func TestCRDsChartTemplatesAreTheGeneratedCRDs(t *testing.T) {
	root, err := RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	list := func(dir string) []string {
		es, err := os.ReadDir(filepath.Join(root, dir))
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range es {
			names = append(names, e.Name())
		}
		slices.Sort(names)
		return names
	}
	gen, tpl := list("crds"), list(filepath.Join("helm", CRDsChart, "templates"))
	if !slices.Equal(gen, tpl) {
		t.Fatalf("crds/ = %v, helm/%s/templates = %v: run 'make generate' and commit", gen, CRDsChart, tpl)
	}
	for _, n := range gen {
		if !bytes.Equal(readRepo(t, "crds/"+n), readRepo(t, filepath.Join("helm", CRDsChart, "templates", n))) {
			t.Errorf("helm/%s/templates/%s differs from crds/%s: run 'make generate' and commit", CRDsChart, n, n)
		}
	}
}

// The CRD chart is versioned by the same tag as the controller chart
// (release-tag.yaml stamps every helm/*/Chart.yaml), and ships no image.
func TestCRDsChartVersionComesFromTheTag(t *testing.T) {
	var chart struct {
		Name       string `json:"name"`
		Version    string `json:"version"`
		AppVersion string `json:"appVersion"`
	}
	if err := yaml.Unmarshal(readRepo(t, filepath.Join("helm", CRDsChart, "Chart.yaml")), &chart); err != nil {
		t.Fatal(err)
	}
	if chart.Name != CRDsChart {
		t.Fatalf("Chart.yaml name = %q, want %q (release-tag.yaml refuses a name that is not the directory)", chart.Name, CRDsChart)
	}
	if chart.Version != "CHART_VERSION" {
		t.Fatalf("Chart.yaml version = %q, want the CHART_VERSION placeholder", chart.Version)
	}
	if chart.AppVersion != "" {
		t.Fatalf("Chart.yaml appVersion = %q, want none: a CRD-only chart ships no image", chart.AppVersion)
	}
	// The schema takes no values: any --set is refused.
	_, err := RenderChart(CRDsChart, "--set", "foo=bar")
	if errors.Is(err, ErrNoHelm) {
		if os.Getenv("CI") != "" {
			t.Fatal("helm is required in CI for the chart tests")
		}
		t.Skip("helm not on PATH")
	}
	if err == nil || !strings.Contains(err.Error(), "foo") {
		t.Fatalf("an unknown value was not refused by the schema: %v", err)
	}
}

// The Krateo composition controller injects Helm's reserved `global` key into every component
// chart at install time. A closed schema that does not declare it renders fine offline (no values
// file carries `global`) and fails only on the in-cluster install, with a chart-inspector 500.
// Both charts must accept it.
func TestChartsAcceptInjectedGlobal(t *testing.T) {
	for _, chart := range []string{Chart, CRDsChart} {
		if _, err := RenderChart(chart, "--set", "global.compositionName=ar", "--set", "global.compositionId=00000000-0000-0000-0000-000000000000"); err != nil {
			t.Errorf("%s refuses the injected global values: %v", chart, err)
		}
	}
}
