package campaign

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	"github.com/krateo-platformops/access-review/internal/auditing"
	"github.com/krateo-platformops/access-review/internal/report"
	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

var auditGR = schema.GroupResource{Group: campaignv1alpha1.Group, Resource: "accessreviewaudits"}

// endpoint is an OTLP endpoint that answers as told and keeps what it accepted.
type endpoint struct {
	answer func([]sdklog.Record) error
	got    []sdklog.Record
	calls  int
}

func (p *endpoint) Export(_ context.Context, rs []sdklog.Record) error {
	p.calls++
	if p.answer != nil {
		if err := p.answer(rs); err != nil {
			return err
		}
	}
	for _, r := range rs {
		p.got = append(p.got, r.Clone())
	}
	return nil
}
func (*endpoint) Shutdown(context.Context) error   { return nil }
func (*endpoint) ForceFlush(context.Context) error { return nil }

var errAway = errors.New(`Post "http://collector:4318/v1/logs": dial tcp 10.0.0.1:4318: connect: connection refused`)

func away([]sdklog.Record) error { return errAway }

// warnings keeps what the controller logs at Info and Warn.
type warnings struct {
	logging.Logger
	lines *[]string
}

func (w warnings) Info(m string, kv ...any) {
	*w.lines = append(*w.lines, "INFO "+m+" "+fmt.Sprint(kv...))
}
func (w warnings) Warn(m string, kv ...any) {
	*w.lines = append(*w.lines, "WARN "+m+" "+fmt.Sprint(kv...))
}
func (w warnings) WithValues(...any) logging.Logger { return w }

// stored is a fixture whose records are stored: a cluster that can refuse or lose writes, an endpoint and a clock.
type stored struct {
	*auditFixture
	cr       *campaignv1alpha1.AccessReviewCampaign
	endpoint *endpoint
	lines    []string
	at       time.Time
	// storeErr answers writes of AccessReviewAudits; onBinding is called before a write of a binding.
	storeErr  func() error
	onBinding func(client.Object) error
	// definition answers reads of the campaigns' definition.
	definition func(*metav1.PartialObjectMetadata) error
}

func newStored(t *testing.T) *stored {
	t.Helper()
	s := &stored{endpoint: &endpoint{}, at: time.Now().UTC().Truncate(time.Second)}
	audits := func(o client.Object) error {
		if _, ok := o.(*campaignv1alpha1.AccessReviewAudit); ok && s.storeErr != nil {
			return s.storeErr()
		}
		switch o.(type) {
		case *rbacv1.RoleBinding, *rbacv1.ClusterRoleBinding:
			if s.onBinding != nil {
				return s.onBinding(o)
			}
		}
		return nil
	}
	s.auditFixture = newAuditFixture(t, nil, &interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.CreateOption) error {
			if err := audits(o); err != nil {
				return err
			}
			if o.GetUID() == "" {
				o.SetUID(types.UID("uid-" + o.GetName()))
			}
			return c.Create(ctx, o, opts...)
		},
		Update: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.UpdateOption) error {
			if err := audits(o); err != nil {
				return err
			}
			return c.Update(ctx, o, opts...)
		},
		Delete: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.DeleteOption) error {
			if err := audits(o); err != nil {
				return err
			}
			return c.Delete(ctx, o, opts...)
		},
		Get: func(ctx context.Context, c client.WithWatch, k client.ObjectKey, o client.Object, opts ...client.GetOption) error {
			if m, ok := o.(*metav1.PartialObjectMetadata); ok {
				if s.definition == nil {
					return nil
				}
				return s.definition(m)
			}
			return c.Get(ctx, k, o, opts...)
		},
	})
	s.cr = auditCampaign()
	if err := s.e.kube.Create(context.Background(), s.cr); err != nil {
		t.Fatal(err)
	}
	s.restart(t, true)
	return s
}

// restart is a new process: nothing in memory. on: audit records are on.
func (s *stored) restart(t *testing.T, on bool) {
	t.Helper()
	s.meters = sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(s.meters))
	lost, err := auditing.NewLost(mp)
	if err != nil {
		t.Fatal(err)
	}
	unstored, err := auditing.NewUnstored(mp)
	if err != nil {
		t.Fatal(err)
	}
	log := warnings{logging.NewNopLogger(), &s.lines}
	s.e.trail = newTrail(s.e.kube, s.e.kube, nil, log, lost, unstored)
	if on {
		s.e.trail.courier = auditing.NewCourier(s.endpoint, nil, sdklog.NewLoggerProvider(), testActor, mp)
	}
	s.e.trail.now = func() time.Time { return s.at }
	s.e.now = func() time.Time { return s.at }
	s.e.log = log
	s.e.notes, s.e.carried, s.e.actedBindings, s.e.decisions = nil, nil, nil, nil
}

// sum is the value of a counter over all its attributes.
func (s *stored) sum(t *testing.T, name string) int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := s.meters.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	var n int64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if d, ok := m.Data.(metricdata.Sum[int64]); ok && m.Name == name {
				for _, p := range d.DataPoints {
					n += p.Value
				}
			}
		}
	}
	return n
}

func (s *stored) object(t *testing.T) *campaignv1alpha1.AccessReviewAudit {
	t.Helper()
	obj, err := s.e.trail.object(context.Background(), s.cr.Name)
	if err != nil {
		t.Fatal(err)
	}
	return obj
}

// steps lists "<entry>/<step>/<outcome>/<delivery>" of the stored object, for the entries of one binding.
func (s *stored) steps(t *testing.T, binding string) []string {
	t.Helper()
	var out []string
	if obj := s.object(t); obj != nil {
		eachStep(&obj.Spec, func(n note, _ string) {
			if n.grant != nil && n.grant.Binding.Name == binding && n.grant.Subject.Name != "keeper" {
				out = append(out, strings.Join([]string{n.step.Step, n.step.Outcome, n.step.Delivery}, "/"))
			}
		})
	}
	return out
}

func (s *stored) update(t *testing.T) error {
	t.Helper()
	return s.e.Update(context.Background(), s.cr)
}

func (s *stored) must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (s *stored) exists(name string) bool {
	return s.e.kube.Get(context.Background(), types.NamespacedName{Namespace: sandboxNS, Name: name}, &rbacv1.RoleBinding{}) == nil
}

// valid checks every accepted record against the schema.
func (s *stored) valid(t *testing.T) {
	t.Helper()
	if len(s.endpoint.got) == 0 {
		t.Error("control: no record to check")
	}
	for _, r := range s.endpoint.got {
		for _, v := range audit.Check(audit.WriterController, audittest.Attributes(r)) {
			t.Errorf("%s %s: %+v", r.Body().AsString(), attrMap(r)[audit.KeyObjectName], v)
		}
	}
}

// has counts the accepted records with that body about an object of that name.
func (s *stored) has(body, name string) int {
	n := 0
	for _, r := range s.endpoint.got {
		if r.Body().AsString() == body && attrMap(r)[audit.KeyObjectName] == name {
			n++
		}
	}
	return n
}

func (s *stored) logged(part string) int {
	n := 0
	for _, l := range s.lines {
		if strings.Contains(l, part) {
			n++
		}
	}
	return n
}

// closed takes the snapshot, revokes everything and closes.
func (s *stored) closed(t *testing.T) {
	t.Helper()
	s.must(t, s.update(t))
	s.revokeAll(t, s.cr)
	s.must(t, s.update(t))
	if ev, err := s.e.getEvidence(context.Background(), s.cr); err != nil || ev == nil {
		t.Fatalf("control: the campaign is not closed: %v", err)
	}
}

// remove is what the runtime does to a campaign being deleted, one pass. gone: its finalizer comes off.
func (s *stored) remove(t *testing.T, since time.Time) (gone bool, err error) {
	t.Helper()
	s.cr.DeletionTimestamp = &metav1.Time{Time: since}
	o, err := s.e.Observe(context.Background(), s.cr)
	s.must(t, err)
	if !o.ResourceExists {
		return true, nil
	}
	return false, s.e.Delete(context.Background(), s.cr)
}

// The record of a stored step is the record sent at once, plus the request id and the phase, at the time of the step.
func TestStoredRecordsAreTheDirectOnes(t *testing.T) {
	direct := newAuditFixture(t, nil, nil)
	cr := auditCampaign()
	ctx := context.Background()
	for _, f := range []func() error{
		func() error { return direct.e.Update(ctx, cr) },
		func() error { direct.revokeAll(t, cr); return direct.e.Update(ctx, cr) },
		func() error { return direct.e.Delete(ctx, cr) },
	} {
		if err := f(); err != nil {
			t.Fatal(err)
		}
	}

	s := newStored(t)
	s.closed(t)
	if len(s.rec.Records()) != 0 || len(s.endpoint.got) != 0 {
		t.Fatalf("control: %d records were sent at once", len(s.rec.Records()))
	}
	if _, err := s.remove(t, s.at); err == nil || !strings.Contains(err.Error(), "waiting for the OTLP endpoint") {
		t.Fatalf("the campaign goes before its records are sent: %v", err)
	}
	s.at = s.at.Add(time.Hour)
	s.must(t, s.e.trail.round(ctx))

	s.valid(t)

	// Resource versions differ: the two clusters had different writes.
	key := func(r sdklog.Record) string {
		var kv []string
		for k, v := range attrMap(r) {
			if k == "k8s.object.resource_version" || (k == "k8s.object.uid" && attrMap(r)["k8s.resource.kind"] == "ConfigMap") {
				continue // the fixtures differ in these two
			}
			if k != audit.KeyObjectResourceVersion && k != audit.KeyRequestID && k != audit.KeyRecordPhase && k != audit.KeyObjectUID && k != audit.KeyObjectContentSHA256 {
				kv = append(kv, k+"="+v)
			}
		}
		slices.Sort(kv)
		return r.Body().AsString() + " " + r.Severity().String() + " " + strings.Join(kv, " ")
	}
	var want, got []string
	for _, r := range direct.rec.Records() {
		want = append(want, key(r))
	}
	ids := map[string]bool{}
	for _, r := range s.endpoint.got {
		got = append(got, key(r))
		a := attrMap(r)
		ids[a[audit.KeyRequestID]] = true
		if a[audit.KeyRecordPhase] != audit.RecordPhaseResult {
			t.Errorf("phase %q", a[audit.KeyRecordPhase])
		}
		if s.at.Sub(r.Timestamp()) < 59*time.Minute {
			t.Errorf("the record carries the time it was sent, not the time of its step: %s", r.Timestamp())
		}
	}
	slices.Sort(want)
	slices.Sort(got)
	if len(want) < 10 || !slices.Equal(want, got) {
		t.Errorf("records differ\n direct: %s\n stored: %s", strings.Join(want, "\n         "), strings.Join(got, "\n         "))
	}
	if len(ids) != len(got) || ids[""] {
		t.Errorf("%d request ids for %d records", len(ids), len(got))
	}
}

// Every step is in the store before the change it is about.
func TestStepIsStoredBeforeTheChange(t *testing.T) {
	s := newStored(t)
	s.must(t, s.update(t))
	s.revokeAll(t, s.cr)
	seen := 0
	s.onBinding = func(o client.Object) error {
		seen++
		if got := s.steps(t, o.GetName()); !slices.Equal(got, []string{"revoked//"}) {
			t.Errorf("binding %s is changed with the steps %v stored", o.GetName(), got)
		}
		return nil
	}
	s.must(t, s.update(t))
	if seen != 4 {
		t.Errorf("control: %d bindings changed, want 4", seen)
	}
}

// Removing access never fails because of a record: it waits once, for the whole campaign, and then goes on.
func TestRevocationsDoNotWaitForTheStoreForever(t *testing.T) {
	s := newStored(t)
	s.endpoint.answer = away
	s.must(t, s.update(t))
	s.revokeAll(t, s.cr)
	all := s.cr.Spec.Decisions
	s.cr.Spec.Decisions = nil
	for _, d := range all { // first all but the one of "solo"
		_, grants, _ := s.e.getSnapshot(context.Background(), s.cr)
		for _, g := range grants {
			if g.ID == d.GrantID && g.Name != "solo" {
				s.cr.Spec.Decisions = append(s.cr.Spec.Decisions, d)
			}
		}
	}
	s.storeErr = func() error { return apierrors.NewInternalError(errors.New("no")) }
	for _, after := range []time.Duration{0, time.Minute, 59 * time.Second} {
		s.at = s.at.Add(after)
		if err := s.update(t); err == nil || !s.exists("team") {
			t.Fatalf("the revocation did not wait: %v", err)
		}
	}
	s.at = s.at.Add(time.Second)
	s.must(t, s.update(t))
	if s.exists("team") {
		t.Fatal("the access is still there two minutes after the first failed write")
	}
	if n := s.sum(t, auditing.MetricStepsUnstored); n != 3 { // shared, team and org; locked is left to a person
		t.Errorf("%d steps counted as not stored, want 3", n)
	}
	// The wait is over for the campaign, not for one revocation.
	s.cr.Spec.Decisions = all
	_ = s.update(t)
	if s.exists("solo") {
		t.Error("a later revocation of the same campaign waited again")
	}
	if n := s.logged("the campaign goes on"); n != 1 {
		t.Errorf("logged %d times", n)
	}
	// What was not stored is sent, and stored once that works.
	s.storeErr, s.endpoint.answer = nil, nil
	s.must(t, s.e.trail.round(context.Background()))
	if s.has(bodyGrantRevoked, "solo") != 1 || s.has(bodyGrantRevoked, "team") != 1 {
		t.Error("the records of the steps that were not stored did not arrive")
	}
	if got := s.steps(t, "solo"); !slices.Contains(got, "revoked/success/Sent") {
		t.Errorf("the steps are not stored now: %v", got)
	}
}

// A decision older than ten minutes does not wait at all, so a controller that keeps restarting holds nothing up.
func TestOldDecisionDoesNotWait(t *testing.T) {
	for _, c := range []struct {
		age  time.Duration
		gone bool
	}{{9 * time.Minute, false}, {10 * time.Minute, true}} {
		s := newStored(t)
		s.must(t, s.update(t))
		_, grants, _ := s.e.getSnapshot(context.Background(), s.cr)
		for i, g := range grants {
			if g.Name != "solo" {
				continue
			}
			d := &campaignv1alpha1.AccessReviewDecision{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprint("d", i), UID: "uid-d"}}
			d.Spec.Campaign, d.Spec.GrantID, d.Spec.Decision = s.cr.Name, g.ID, campaignv1alpha1.DecisionRevoke
			d.Spec.ReviewedBy = sentinelIdentity
			d.CreationTimestamp = metav1.NewTime(s.at.Add(-c.age))
			s.must(t, s.e.kube.Create(context.Background(), d))
		}
		s.storeErr = func() error { return apierrors.NewInternalError(errors.New("no")) }
		_ = s.update(t)
		if s.exists("solo") == c.gone {
			t.Errorf("decision %s old: access removed = %v, want %v", c.age, !c.gone, c.gone)
		}
	}
}

// A controller that ends in the middle: the next one finds every step again and says only what it knows.
func TestRestartInTheMiddle(t *testing.T) {
	crash := errors.New("the process ended")
	for _, c := range []struct {
		name string
		// made: the change to the binding was made before the end.
		made bool
		want string
	}{
		{"before the change", false, bodyGrantRevoked},
		{"after the change", true, bodyRevokeUnknown},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newStored(t)
			s.must(t, s.update(t))
			s.revokeAll(t, s.cr)
			ended := false
			s.onBinding = func(o client.Object) error {
				if o.GetName() != "solo" {
					return nil
				}
				if c.made {
					s.onBinding = nil
					s.must(t, s.e.kube.Delete(context.Background(), &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "solo", Namespace: sandboxNS}}))
				}
				ended = true
				return crash
			}
			s.storeErr = func() error {
				if ended {
					return crash
				}
				return nil
			}
			if err := s.update(t); err == nil || !ended {
				t.Fatal("control: the pass did not end early")
			}
			if got := s.steps(t, "solo"); !slices.Equal(got, []string{"revoked//"}) {
				t.Fatalf("control: stored before the end: %v", got)
			}
			s.onBinding, s.storeErr = nil, nil
			s.restart(t, true)
			s.must(t, s.update(t))
			s.must(t, s.e.trail.round(context.Background()))
			for _, body := range []string{bodyGrantRevoked, bodyRevokeUnknown} {
				want := 0
				if body == c.want {
					want = 1
				}
				if n := s.has(body, "solo"); n != want {
					t.Errorf("%d records %q, want %d", n, body, want)
				}
			}
			s.valid(t)
			if o, err := s.e.Observe(context.Background(), s.cr); err != nil || !o.ResourceUpToDate {
				t.Errorf("the campaign is not settled: %+v %v", o, err)
			}
			if a := s.cr.Status.Audit; a == nil || a.Stored != a.Sent || a.Stored < 10 || a.NotStorable != 0 {
				t.Errorf("status.audit = %+v", a)
			}
		})
	}
}

// The endpoint is away for the whole life of the campaign and of the process: the records arrive all the same, once.
func TestRecordsOutliveTheProcess(t *testing.T) {
	s := newStored(t)
	s.endpoint.answer = away
	s.closed(t)
	if err := s.e.trail.round(context.Background()); err == nil {
		t.Fatal("control: the endpoint is not away")
	}
	s.restart(t, true)
	s.endpoint.answer = nil
	if !s.e.trail.list(context.Background()) {
		t.Fatal("the stored objects cannot be listed")
	}
	for range 2 {
		s.must(t, s.e.trail.round(context.Background()))
		s.e.trail.look(s.cr.Name)
	}
	if n := s.has(bodyEvidenceRecorded, "q4-review-evidence"); n != 1 {
		t.Errorf("%d records of the report, want 1", n)
	}
	if len(s.endpoint.got) < 10 {
		t.Errorf("%d records arrived", len(s.endpoint.got))
	}
}

// The campaign went while a version ran that does not know the object: what waits is sent, then the object goes.
func TestCampaignGoneRecordsAreSent(t *testing.T) {
	s := newStored(t)
	s.endpoint.answer = away
	s.closed(t)
	s.must(t, s.e.kube.Delete(context.Background(), s.cr))
	s.restart(t, true)
	s.e.trail.list(context.Background())
	if err := s.e.trail.round(context.Background()); err == nil || s.object(t) == nil {
		t.Fatalf("the object went with its records unsent: %v", err)
	}
	s.endpoint.answer = nil
	s.must(t, s.e.trail.round(context.Background()))
	if s.has(bodyGrantRevoked, "solo") != 1 || s.has(bodyEvidenceRecorded, "q4-review-evidence") != 1 {
		t.Errorf("records did not arrive: %d in all", len(s.endpoint.got))
	}
	if s.object(t) != nil {
		t.Error("the object is still there")
	}
	if n := s.sum(t, auditing.MetricRecordsLost); n != 0 {
		t.Errorf("%d records counted as lost", n)
	}
}

// An object of the same name belongs to an earlier campaign: nothing is added to it, nothing in it is taken for the new one.
func TestObjectOfAnEarlierCampaign(t *testing.T) {
	s := newStored(t)
	s.endpoint.answer = away
	s.must(t, s.update(t)) // the snapshot's step is stored for the first campaign
	ctx := context.Background()
	s.must(t, s.e.kube.Delete(ctx, s.cr))
	s.must(t, s.e.kube.Delete(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: testStorageNS, Name: "q4-review-snapshot"}}))
	s.cr = auditCampaign()
	s.cr.UID = "uid-second"
	s.must(t, s.e.kube.Create(ctx, s.cr))
	s.restart(t, true)
	if err := s.update(t); !errors.Is(err, errOtherCampaign) {
		t.Fatalf("the new campaign does not wait for the old object: %v", err)
	}
	if o := s.object(t); o.Spec.Campaign.UID != testCampaignUID || len(o.Spec.ConfigMaps) != 1 {
		t.Fatalf("the old object was changed: %+v", o.Spec)
	}
	s.endpoint.answer = nil
	s.must(t, s.e.trail.round(ctx))
	s.must(t, s.update(t))
	if o := s.object(t); o == nil || o.Spec.Campaign.UID != "uid-second" {
		t.Fatalf("the new campaign has no object of its own: %+v", o)
	}
	s.must(t, s.e.trail.round(ctx))
	causes := map[string]int{}
	for _, r := range s.endpoint.got {
		causes[attrMap(r)[audit.KeyCauseUID]]++
	}
	if causes[testCampaignUID] != 1 || causes["uid-second"] != 1 {
		t.Errorf("records by campaign: %v", causes)
	}
}

// A campaign goes when all its records are accepted, and its object goes with it.
func TestDeletionWaitsForTheEndpoint(t *testing.T) {
	s := newStored(t)
	s.endpoint.answer = away
	s.closed(t)
	since := s.at
	for range 3 {
		s.at = s.at.Add(time.Hour)
		if gone, err := s.remove(t, since); gone || err == nil {
			t.Fatal("the campaign goes with its records unsent")
		}
	}
	_, err := s.remove(t, since)
	obj := s.object(t)
	_, _, waiting, _ := count(&obj.Spec)
	if waiting < 10 || !strings.HasPrefix(err.Error(), fmt.Sprintf("%d audit records", waiting)) {
		t.Errorf("%d wait, the message is %q", waiting, err)
	}
	s.endpoint.answer = nil
	s.must(t, s.e.trail.round(context.Background()))
	for range 2 {
		if gone, err := s.remove(t, since); gone || err != nil {
			t.Fatalf("gone=%v err=%v before the object is deleted", gone, err)
		}
		s.at = s.at.Add(2 * time.Minute) // the runtime's passes can be this far apart
	}
	if s.object(t) != nil {
		t.Error("the object is still there")
	}
	if gone, _ := s.remove(t, since); !gone {
		t.Error("the campaign does not go")
	}
	if n := s.has("", "q4-review-evidence"); n != 1 {
		t.Errorf("%d kept records of the report, want 1", n)
	}
}

// The ways a campaign goes without its records, each after five minutes, said and counted.
func TestDeletionDoesNotWaitForever(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(*stored, time.Time)
		// kept: the object cannot be deleted, so what it holds is not lost.
		kept bool
	}{
		{"the definition is being deleted", func(s *stored, since time.Time) {
			s.definition = func(m *metav1.PartialObjectMetadata) error {
				m.DeletionTimestamp = &metav1.Time{Time: since}
				return nil
			}
		}, false},
		{"the store refuses every write", func(s *stored, _ time.Time) {
			s.storeErr = func() error { return apierrors.NewForbidden(auditGR, "q4-review", errors.New("no")) }
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newStored(t)
			s.endpoint.answer = away
			s.closed(t)
			since := s.at
			c.set(s, since)
			s.at = since.Add(5*time.Minute - time.Second)
			if gone, err := s.remove(t, since); gone || err == nil {
				t.Fatal("it did not wait")
			}
			s.at = since.Add(5 * time.Minute)
			gone := false
			for range 3 {
				gone, _ = s.remove(t, since)
				s.at = s.at.Add(time.Minute)
			}
			if !gone {
				t.Fatal("the campaign does not go after five minutes")
			}
			if s.logged("WARN") == 0 {
				t.Errorf("log: %v", s.lines)
			}
			lost := s.sum(t, auditing.MetricRecordsLost)
			if !c.kept {
				if lost < 10 {
					t.Errorf("%d records counted as lost", lost)
				}
				return
			}
			// Only the two records of the kept ConfigMaps were in memory alone; the stored ones arrive later.
			if lost != 2 {
				t.Errorf("%d records counted as lost, want 2", lost)
			}
			s.must(t, s.e.kube.Delete(context.Background(), s.cr))
			s.storeErr, s.endpoint.answer = nil, nil
			s.e.trail.list(context.Background())
			s.must(t, s.e.trail.round(context.Background()))
			if s.has(bodyGrantRevoked, "solo") != 1 || s.object(t) != nil {
				t.Error("the stored records did not arrive, or their object stays")
			}
		})
	}
	t.Run("a definition that cannot be read stays", func(t *testing.T) {
		s := newStored(t)
		s.definition = func(*metav1.PartialObjectMetadata) error {
			return apierrors.NewForbidden(schema.GroupResource{Resource: "customresourcedefinitions"}, "x", errors.New("no"))
		}
		s.at = s.at.Add(time.Hour)
		if s.e.trail.definitionEnds(context.Background()) {
			t.Error("a refused read counts as a deletion")
		}
	})
}

// Audit records switched off: what waits is dropped, with one line per campaign that has the number.
func TestSwitchedOffDropsWhatWaits(t *testing.T) {
	s := newStored(t)
	s.endpoint.answer = away
	s.closed(t)
	obj := s.object(t)
	_, _, waiting, _ := count(&obj.Spec)
	s.restart(t, false)
	s.lines = nil
	s.e.trail.list(context.Background())
	for range 2 {
		s.must(t, s.e.trail.round(context.Background()))
		s.e.trail.look(s.cr.Name)
	}
	if s.object(t) != nil {
		t.Error("the object is still there")
	}
	if len(s.lines) != 1 || !strings.Contains(s.lines[0], fmt.Sprint(waiting)) {
		t.Errorf("log: %v, want one line with %d", s.lines, waiting)
	}
	if gone, err := s.remove(t, s.at); gone || err != nil {
		t.Errorf("the campaign waits although records are off: %v", err)
	}
}

// The definition of AccessReviewAudit is not installed: reviews go on, their records are sent from memory.
func TestOldDefinitions(t *testing.T) {
	s := newStored(t)
	s.storeErr = func() error { return apierrors.NewNotFound(auditGR, "") }
	if err := s.update(t); err == nil {
		t.Fatal("control: the first pass does not wait")
	}
	s.at = s.at.Add(2 * time.Minute)
	s.closed(t)
	s.must(t, s.update(t))
	_ = s.e.trail.round(context.Background())
	if s.has(bodyGrantRevoked, "solo") != 1 || s.has(bodyEvidenceRecorded, "q4-review-evidence") != 1 {
		t.Errorf("records did not arrive: %d", len(s.endpoint.got))
	}
	since := s.at
	s.at = s.at.Add(5 * time.Minute)
	gone := false
	for range 4 {
		gone, _ = s.remove(t, since)
		_ = s.e.trail.round(context.Background())
		s.at = s.at.Add(time.Minute)
	}
	if !gone {
		t.Error("the campaign does not go")
	}
}

// One record the endpoint refuses holds up no other, is not sent again, and is counted.
func TestRefusedRecordHoldsUpNothing(t *testing.T) {
	for _, answer := range []error{
		errors.New("failed to send logs to http://c:4318/v1/logs: 400 Bad Request (body: x)"),
		errors.New("OTLP partial success: no (1 logs rejected)"),
	} {
		s := newStored(t)
		s.endpoint.answer = func(rs []sdklog.Record) error {
			for _, r := range rs {
				if attrMap(r)[audit.KeyObjectName] == "solo" && r.Body().AsString() == bodyGrantRevoked {
					return answer
				}
			}
			return nil
		}
		s.closed(t)
		s.must(t, s.e.trail.round(context.Background()))
		if s.has(bodyEvidenceRecorded, "q4-review-evidence") != 1 || s.has(bodyGrantRevoked, "team") != 1 {
			t.Errorf("%v: other records did not arrive", answer)
		}
		if got := s.steps(t, "solo"); !slices.Contains(got, "revoked/success/Lost") {
			t.Errorf("%v: steps %v", answer, got)
		}
		if n := s.sum(t, auditing.MetricRecordsLost); n != 1 {
			t.Errorf("%v: %d lost, want 1", answer, n)
		}
		calls := s.endpoint.calls
		s.e.trail.look(s.cr.Name)
		s.must(t, s.e.trail.round(context.Background()))
		if s.endpoint.calls != calls {
			t.Errorf("%v: it was sent again", answer)
		}
	}
}

// The sender keeps its pace: a failed round is not repeated at once by new work, and Start ends with its context.
func TestSenderStops(t *testing.T) {
	s := newStored(t)
	s.endpoint.answer = away
	s.closed(t)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	go func() {
		for ctx.Err() == nil {
			s.e.trail.look(s.cr.Name)
			time.Sleep(5 * time.Millisecond)
		}
	}()
	if err := s.e.trail.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if s.endpoint.calls != 1 {
		t.Errorf("%d requests in half a second to an endpoint that is away, want 1", s.endpoint.calls)
	}
	if n := s.logged("records are waiting"); n != 1 {
		t.Errorf("logged %d times", n)
	}
}

func TestMergeKeepsBoth(t *testing.T) {
	at := func(n int) metav1.MicroTime { return metav1.NewMicroTime(time.Unix(int64(n), 0)) }
	g := func(steps ...campaignv1alpha1.AuditStep) *campaignv1alpha1.AccessReviewAuditSpec {
		return &campaignv1alpha1.AccessReviewAuditSpec{Grants: []campaignv1alpha1.AuditGrant{{ID: "g", Steps: steps}}}
	}
	st := func(name, outcome, delivery string, n int) campaignv1alpha1.AuditStep {
		return campaignv1alpha1.AuditStep{Step: name, Outcome: outcome, Delivery: delivery, Time: at(n)}
	}
	got := merge(g(st("revoked", "", "", 1), st("decided", "success", "", 2)), g(st("revoked", "success", "", 3), st("decided", "success", "Sent", 2)))
	want := g(st("revoked", "success", "", 3), st("decided", "success", "Sent", 2))
	if fmt.Sprint(got.Grants) != fmt.Sprint(want.Grants) {
		t.Errorf("got  %v\nwant %v", got.Grants, want.Grants)
	}
	// A record sent before must not become unsent.
	got = merge(g(st("decided", "success", "Sent", 2)), g(st("decided", "success", "", 2)))
	if got.Grants[0].Steps[0].Delivery != "Sent" {
		t.Error("a sent record waits again")
	}
}

// An entry has at most four steps, whatever happens to its grant, so the size of the object is bounded.
func TestStepsOfAGrantAreBounded(t *testing.T) {
	const failed, refused, denied, decided, revoked = campaignv1alpha1.AuditStepFailed, campaignv1alpha1.AuditStepRefused,
		campaignv1alpha1.AuditStepDenied, campaignv1alpha1.AuditStepDecided, campaignv1alpha1.AuditStepRevoked
	outcome := map[string]string{failed: audit.OutcomeFailure, refused: audit.OutcomeFailure, denied: audit.OutcomeDenied,
		decided: audit.OutcomeSuccess, revoked: audit.OutcomeSuccess}
	code := map[string]int32{failed: 500, refused: 403}
	attempts := []string{failed, refused, revoked}
	most := 0
	// Every order of four attempts, then the close, with every record waiting and with every record sent at once.
	for _, sent := range []bool{false, true} {
		for i := range 3 * 3 * 3 * 3 {
			order := []string{attempts[i%3], attempts[i/3%3], attempts[i/9%3], attempts[i/27%3], denied, decided}
			spec := &campaignv1alpha1.AccessReviewAuditSpec{}
			for k, name := range order {
				apply(spec, []note{{grant: &campaignv1alpha1.AuditGrant{ID: "g"}, step: campaignv1alpha1.AuditStep{Step: name,
					Outcome: outcome[name], StatusCode: code[name], Time: metav1.NewMicroTime(time.Unix(int64(k), 0))}}})
				if sent {
					for j := range spec.Grants[0].Steps {
						spec.Grants[0].Steps[j].Delivery = campaignv1alpha1.AuditDeliverySent
					}
				}
				prune(spec)
			}
			n := len(spec.Grants[0].Steps)
			most = max(most, n)
			if n > 4 || (sent && n > 3) {
				t.Fatalf("%v (sent %v): %d steps: %v", order, sent, n, spec.Grants[0].Steps)
			}
		}
	}
	if most != 4 {
		t.Errorf("control: at most %d steps", most)
	}
}

// The record of a revocation that waits keeps its own decision when the grant gets another one.
func TestWaitingRecordKeepsItsDecision(t *testing.T) {
	n := func(uid, step string) note {
		return note{grant: &campaignv1alpha1.AuditGrant{ID: "g", Decision: campaignv1alpha1.AuditDecision{By: decidedByPerson, UID: uid}},
			step: campaignv1alpha1.AuditStep{Step: step, Outcome: audit.OutcomeSuccess}}
	}
	spec := &campaignv1alpha1.AccessReviewAuditSpec{}
	apply(spec, []note{n("first", campaignv1alpha1.AuditStepRevoked)})
	over := apply(spec, []note{n("second", campaignv1alpha1.AuditStepDecided)})
	if len(over) != 1 || spec.Grants[0].Decision.UID != "first" || len(spec.Grants[0].Steps) != 1 {
		t.Errorf("not taken: %d, stored: %+v", len(over), spec.Grants[0])
	}
	spec.Grants[0].Steps[0].Delivery = campaignv1alpha1.AuditDeliverySent
	if over = apply(spec, []note{n("second", campaignv1alpha1.AuditStepDecided)}); len(over) != 0 || spec.Grants[0].Decision.UID != "second" {
		t.Errorf("after the record is sent: not taken: %d, stored: %+v", len(over), spec.Grants[0])
	}
}

// Whether an announced revocation was made is read from the apiserver: a cache that is behind must not decide it.
func TestAnnouncedStepIsNotSettledFromTheCache(t *testing.T) {
	s := newStored(t)
	s.must(t, s.update(t))
	s.revokeAll(t, s.cr)
	ended := false
	s.onBinding = func(client.Object) error { ended = true; return errors.New("the process ended") }
	s.storeErr = func() error {
		if ended {
			return errors.New("the process ended")
		}
		return nil
	}
	_ = s.update(t)
	if got := s.steps(t, "solo"); !slices.Equal(got, []string{"revoked//"}) {
		t.Fatalf("control: stored before the end: %v", got)
	}
	s.onBinding, s.storeErr = nil, nil
	s.restart(t, true)
	// The next controller's cache does not have the binding; the apiserver does.
	s.e.kube = interceptor.NewClient(s.e.kube.(client.WithWatch), interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, k client.ObjectKey, o client.Object, opts ...client.GetOption) error {
			if _, ok := o.(*rbacv1.RoleBinding); ok && k.Name == "solo" {
				return apierrors.NewNotFound(schema.GroupResource{Group: rbacGroup, Resource: "rolebindings"}, k.Name)
			}
			return c.Get(ctx, k, o, opts...)
		},
	})
	s.must(t, s.update(t))
	s.must(t, s.e.trail.round(context.Background()))
	if n := s.has(bodyRevokeUnknown, "solo"); n != 0 {
		t.Errorf("%d records say unknown about a binding that is still there", n)
	}
	if n := s.has(bodyGrantRevoked, "team"); n != 1 {
		t.Errorf("control: %d records of another revocation, want 1", n)
	}
}

// Somebody gets a binding between its read and its delete: that subject stays, the reviewed one goes in the next pass.
func TestSubjectAddedBeforeTheDeleteStays(t *testing.T) {
	s := newStored(t)
	ctx := context.Background()
	key := types.NamespacedName{Namespace: sandboxNS, Name: "solo"}
	rb := &rbacv1.RoleBinding{}
	// "editor" may be bound by the controller, so the second pass can update the binding.
	s.must(t, s.e.kube.Get(ctx, key, rb))
	rb.RoleRef.Name = "editor"
	s.must(t, s.e.kube.Update(ctx, rb))
	s.must(t, s.update(t))
	s.revokeAll(t, s.cr)
	added := false
	s.onBinding = func(o client.Object) error {
		if o.GetName() == "solo" && !added {
			added = true
			rb := &rbacv1.RoleBinding{}
			s.must(t, s.e.kube.Get(ctx, key, rb))
			rb.Subjects = append(rb.Subjects, rbacv1.Subject{Kind: rbacv1.UserKind, Name: "later"})
			s.must(t, s.e.kube.Update(ctx, rb))
		}
		return nil
	}
	if err := s.update(t); err == nil || !added {
		t.Fatalf("the first pass did not meet the change: %v", err)
	}
	if got := s.steps(t, "solo"); !slices.Equal(got, []string{"failed/failure/"}) {
		t.Errorf("after the conflict: steps %v", got)
	}
	s.must(t, s.update(t))
	s.must(t, s.e.kube.Get(ctx, key, rb))
	if len(rb.Subjects) != 1 || rb.Subjects[0].Name != "later" {
		t.Errorf("subjects after the second pass: %+v", rb.Subjects)
	}
	obj := s.object(t)
	if _, _, _, announced := count(&obj.Spec); announced != 0 {
		t.Errorf("%d steps have no outcome", announced)
	}
	if got := s.steps(t, "solo"); !slices.Equal(got, []string{"failed/failure/", "revoked/success/", "decided/success/"}) {
		t.Errorf("steps %v", got)
	}
}

// An announced ConfigMap is settled with the campaign's own, not with one of the same name that belongs to another review.
func TestStepIsSettledWithItsOwnConfigMap(t *testing.T) {
	for uid, want := range map[string]int{testCampaignUID: 1, "another-uid": 0} {
		s := newStored(t)
		ctx := context.Background()
		cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: testStorageNS, Name: "q4-review-snapshot",
			Annotations: map[string]string{report.CampaignUIDAnnotation: uid}}}
		s.e.emitConfigMap(ctx, s.cr, cm, roleSnapshot, "", 0, "sum")
		s.must(t, s.e.announce(ctx, s.cr, time.Time{}))
		if o := s.object(t); o == nil || len(o.Spec.ConfigMaps) != 1 {
			t.Fatalf("control: the step is not announced: %+v", o)
		}
		s.must(t, s.e.kube.Create(ctx, cm))
		s.must(t, s.e.trail.resolve(ctx, auditCampaignOf(s.cr), true))
		got := 0
		if o := s.object(t); o != nil {
			for _, c := range o.Spec.ConfigMaps {
				for _, step := range c.Steps {
					if step.Outcome == audit.OutcomeSuccess {
						got++
					}
				}
			}
		}
		if got != want {
			t.Errorf("a ConfigMap of %s: %d steps recorded as done, want %d", uid, got, want)
		}
	}
}
