# AccessReviewCampaign — verification

The controller is covered at four levels.

## 1. Unit — state machine (fake client)
`internal/controllers/campaign/campaign_test.go` drives the full
Open → InReview → Closed flow against a fake client: snapshot of the
grants-in-scope, reviewer decisions applied (revoke of a group membership
leaves the other subject and deletes a single-subject binding), deadline
`onExpiry` Keep vs Revoke, and reviewer namespace affinity.

`internal/controllers/campaign/revoke_test.go` covers how revocations are
applied (fake client with interceptors):

- a revocation on a binding whose role the controller may not bind, and that
  keeps other subjects, is **not attempted**: it is listed in
  `status.manualActions` with a reason, every other decision is applied (an
  update on a rebindable role, a delete of a binding whose subjects are all
  revoked whatever its role, a single-subject delete) and the campaign closes
  with outcome `ManualActionRequired` in the evidence;
- **a revoke error on one binding does not stop the others**: each binding is
  attempted, the errors are aggregated, and the campaign is not closed until
  they clear (the evidence never records a live grant as revoked);
- an update the apiserver refuses (Forbidden) becomes a manual action with the
  apiserver's reason instead of holding the campaign;
- the same on deadline expiry with `onExpiry: Revoke`;
- the rebindable-role lists refuse a wildcard or an empty name.

`internal/controllers/campaign/names_test.go` covers that a review uses only its own snapshot, report and decisions:

- a review whose name belongs to another review's snapshot or report does not start, changes nothing and says why; its
  deletion leaves those ConfigMaps alone and records nothing about them; it goes on once they are gone;
- ConfigMaps without the campaign's uid (earlier versions) belong to it unless they are older;
- decisions older than the campaign keep it from starting, and are listed as ignored once it has its snapshot; one of
  the same second counts.

`names_envtest_test.go` repeats it with the uids and creation times of a real apiserver.

`internal/controllers/campaign/lasting_test.go` covers the second look at revoked grants: the wait; a binding that comes
back once, twice, under another name or cluster-wide; another role or namespace, which is not the same access; a stale
cache; bindings that cannot be listed, for an hour and then closed as not confirmed; later looks, which delete nothing and
send one event per return.

## 2. Unit — evidence core
`internal/report/report_test.go` covers the report primitives:
`GrantID` is stable and collision-free across every identity field (including
field boundaries), snapshot/evidence serialization is deterministic and
order-independent, and `Evidence.Marshal` returns a sha256 that is exactly
`sha256(payload)`, the value a reader recomputes.

## 2b. Chart — what `helm template` renders
`internal/chartrender/chart_test.go` renders the chart with helm (stamped like
`release-tag.yaml` does) and asserts on the output:

- every rendered `bind` rule is scoped by a non-empty `resourceNames` list with
  no wildcard; by default it is exactly the six CMP roles, and the controller
  env carries the same list;
- an empty list renders no `bind` rule at all;
- `rbac.rebindableRoles` renders one Role + RoleBinding per namespace;
- a wildcard, an empty name, an empty `names` list, a missing or duplicated
  namespace **fail the render**, through the values schema and, with
  `--skip-schema-validation`, through the template guard;
- `version`, `appVersion` and `image.tag` are the `CHART_VERSION`
  placeholder, the release workflows stamp it and tag the image from the same
  ref, and the stamped chart runs the image of its own version.

The chart tests need helm on PATH (CI installs it; locally they skip without
it). All of the above run in the default build: `make test`.

## 3. Integration — real apiserver (envtest)
`internal/controllers/campaign/campaign_envtest_test.go`
(`//go:build integration`) drives the same flow against a real
kube-apiserver + etcd (envtest; no kubelet — the controller only touches RBAC
bindings and ConfigMaps, never pods). It proves the API semantics a fake client
does not enforce:

- real RBAC list with namespace + **label-selector** scoping;
- a real binding **Update** that drops one subject while keeping the rest;
- a real binding **Delete** when the last subject of a grant is revoked;
- the snapshot and evidence ConfigMaps surviving read-back, with
  the evidence sha256 recomputed from the stored payload and matched against the
  checksum annotation and `status.evidenceSHA256`;
- re-running the reconcile after close is a no-op (no write to the immutable
  ConfigMaps).

A second test, `TestCampaign_EnvtestRestrictedControllerRBAC`, runs the
controller with a client **impersonating its ServiceAccount** and holding only
the RBAC the chart renders, so the real authorizer and the RBAC escalation
check apply (the first test runs as cluster admin, which is how the refused
partial revoke shipped unnoticed):

1. with the chart's ClusterRole minus `bind` (what 0.1.4 shipped), removing one
   subject from a multi-subject binding is refused with `attempting to grant
   RBAC permissions not currently held`; the controller turns it into a manual
   action, still applies the delete that follows, and closes;
2. with the chart's default RBAC, the same update succeeds on a RoleBinding and
   a ClusterRoleBinding referencing listed roles, the SA may not bind `edit` or
   every ClusterRole, a binding on `edit` is reported as a manual action
   without being attempted, and the campaign closes.

Run them:

```sh
make test-integration
```

which fetches the envtest control-plane binaries via `setup-envtest` and runs
the tagged test. It is excluded from the default build and `t.Skip`s when
`KUBEBUILDER_ASSETS` is unset, so CI and `go test ./...` are unaffected.

### Real-behavior note
On a real cluster, `scope.includeClusterRoleBindings: true` with **no**
`labelSelector` snapshots every ClusterRoleBinding, including the ~12 bootstrap
`system:*` bindings the apiserver ships. A real campaign scopes to the grants it
owns with `scope.labelSelector` (e.g. capability-derived bindings); the
integration test does the same. The fake-client unit test cannot surface this
because it starts from an empty cluster.

## 3b. Stopping and uninstalling — the chart of this source tree on kind
`hack/e2e-stop.sh <version>` installs the chart with an image built from this source and a collector. The endpoint is away
while a review runs, then the controller stops, then the endpoint is back:

- the lease is taken over (the controller ends with exit code 1), or the pod is deleted: the record arrives, once;
- the pod is deleted while the endpoint accepts connections and never answers: the pod ends by itself inside its grace
  period, and the record arrives, once;
- a campaign is deleted: it says how many records wait, and goes when they are sent;
- `otel.auditLogs: false`: the campaign goes at once and the log has the number;
- the controller is uninstalled before the definitions: both ways out that the README describes, the second with the very
  commands of the README;
- `--version` and the records' `service.version` are the version of the build.

The order of storing, changing and sending, the limits, and an end in the middle are in
`internal/controllers/campaign/trail_test.go`; the largest review with every change refused and an end in the middle runs on a
real apiserver in `trail_envtest_test.go`.

`main_test.go` keeps `os.Exit` to one place, and the manager's and the flush's limits inside the pod's grace period.

## 4. End-to-end — the published release on kind
`hack/e2e-kind.sh <chart-version>` installs the **published** chart
(`oci://ghcr.io/krateo-platformops/charts/access-review`) and image on a
disposable kind cluster and drives real campaigns against a real kubelet and a
real RBAC authorizer:

- the controller pod becomes Ready as UID:GID `65532:65532` (read from the
  container runtime), and the image alone is accepted under `runAsNonRoot`
  without a `runAsUser` override — the defect that kept 0.1.0–0.1.2 from ever
  starting;
- the chart's `appVersion` (`app.kubernetes.io/version`) is the chart version;
- RBAC: the controller SA may bind `krateo-role-operator` (a stand-in for the
  CMP role) but not `edit`, not every ClusterRole, and may not escalate; a
  server-side dry-run update removing a subject is accepted on a
  `krateo-role-operator` binding and refused by the escalation check on an
  `edit` binding;
- a label-scoped campaign snapshots exactly the labelled grants, applies
  reviewer decisions (revoke the only subject → binding deleted; revoke one
  subject of a multi-subject binding on a listed role → binding updated) and
  closes with an evidence ConfigMap whose recomputed sha256 matches
  the annotation and `status.evidenceSHA256`;
- an independent campaign over single-subject grants exercises the delete path
  on its own;
- step 10: a campaign mixing a revocation on `edit` (not listed) with a plain
  delete applies the delete, lists the other in `status.manualActions` and in
  the evidence (`ManualActionRequired`), and closes;
- reviewer decisions are written as the reviewer (`kubectl --as=<reviewer>`), as the portal does, with the chart's decision
  admission on (its default); a cluster admin writing a decision for someone else is refused by that admission;
- the controller logs no `Forbidden`.

```sh
kind create cluster --name ar-e2e --kubeconfig /tmp/ar-e2e.kubeconfig
KUBECONFIG=/tmp/ar-e2e.kubeconfig hack/e2e-kind.sh <x.y.z>
kind delete cluster --name ar-e2e --kubeconfig /tmp/ar-e2e.kubeconfig
```

The script installs the `access-review-crds` chart of the same version first
(the CRD's only source since it moved out of the main chart's `crds/`; for a
published release older than that chart it says so and relies on the main
chart's `crds/`). `CHART_DIR=helm/access-review` installs the chart, and
`helm/access-review-crds`, from the source tree
instead, stamped with `<x.y.z>` the way `release-tag.yaml` stamps it, with the
**published** image of that version (nothing is built or loaded locally). That
proves a chart change (RBAC, env) against an already released controller.
`MANUAL_ACTION_CHECKS=0` skips step 10, which needs a controller that reports
manual actions (released after 0.1.4).

### What each proof covers (partial revoke fix)

| proof | covers | does not cover |
|---|---|---|
| unit (`revoke_test.go`) | the controller logic: not-listed role → manual action, per-binding planning, error aggregation, Forbidden fallback, no close on hard errors | real RBAC |
| chart tests | what the chart renders: `bind` scoped to named roles, refusal of wildcard/empty, env in step with RBAC, versions from the tag | the apiserver |
| envtest, restricted client | the new controller code **as the controller SA with only the chart's RBAC**, against the real authorizer and escalation check: refused update without `bind`, accepted with it, manual action for an unlisted role, iteration past a refusal, campaign closes | a kubelet, the image |
| kind e2e, `CHART_DIR` + published 0.1.4 image | the chart's RBAC on a real cluster: `bind` scoped, escalation check accepts/refuses as expected, and the 0.1.4 controller's partial revoke on a listed role now succeeds and the campaign closes | the new controller code (0.1.4 predates it): step 10 skipped |
| kind e2e, next release | everything above with the released controller, step 10 included | — (not run yet: needs the release) |

## Last run
2026-11-01, kind v1.36.1, fresh cluster per run:

- **`CHART_DIR=helm/access-review MANUAL_ACTION_CHECKS=0 hack/e2e-kind.sh 0.1.4`**
  (this branch's chart, published 0.1.4 image): **39 PASS / 0 FAIL**, step 10
  skipped. The partial revoke on a `krateo-role-operator` binding is applied
  by the 0.1.4 controller and the campaign closes with valid evidence.
- Control, **published chart 0.1.4**, same script: **26 PASS / 8 FAIL**:
  appVersion `0.1.0`, no `bind`, the subject removal refused by the
  escalation check, and, since 0.1.4's `Update()` stops at the first revoke
  error, the delete of `view-mario` is never applied either and the campaign
  stays `InReview` with no evidence (12 `Forbidden` in the controller log).

2026-11-01, envtest k8s 1.35.0: `make test` green (with helm 3.19);
`make test-integration` both tests `PASS` (admin ~4s, restricted SA ~6s).

2026-10-28, envtest k8s 1.35.0: `make test` green; integration test `PASS` (~6s).
