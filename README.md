# krateo-access-review

Krateo access-review campaigns — `AccessReviewCampaign` CRD + controller
(built on [`provider-runtime`](https://github.com/krateoplatformops/provider-runtime)).

An access review (re-certification) campaign is a real workflow with state,
so it is modeled as a dedicated CRD driven by a lightweight controller:

```
Open ──snapshot──▶ InReview ──all decided / deadline──▶ Closed
```

1. **Open** — on creation the controller snapshots the **grants-in-scope**:
   every `(binding, subject)` pair of the `RoleBinding`s (and optionally
   `ClusterRoleBinding`s) selected by `spec.scope`. `User` subjects are
   direct grants, `Group` subjects capture group memberships granted through
   RBAC. The snapshot is persisted as an **immutable ConfigMap**
   (`<campaign>-snapshot`, key `grants.json`) and each grant gets a stable
   id and a deterministically assigned reviewer.
2. **InReview** — reviewers record `Approve`/`Revoke` decisions through the
   portal (one `AccessReviewDecision` object per decision, see below). The
   controller applies them: **revoke = delete the RoleBinding grant** (the
   subject is removed from the binding; the binding itself is deleted once
   it holds no more subjects). Every action emits a Kubernetes event.
   Removing a subject from a binding that keeps others is an update, which
   the controller applies only on bindings whose role it may bind (see
   [RBAC](#rbac-the-roles-the-controller-may-rebind)); any other such
   revocation is listed in `status.manualActions` for a human and does not
   hold the campaign. One failing revocation never stops the others.
   `status.revoked` (column `REVOKED`) counts only the revocations in effect;
   `status.needsPerson` (column `NEEDS-PERSON`) counts the ones listed in
   `status.manualActions`, whose subject still has the access.
3. **Closed** — once every grant is decided, or the `spec.deadline` expires
   (undecided grants handled per `spec.onExpiry`: `Keep`, default, or
   `Revoke`), the controller writes a **report** of the campaign: a
   sha256-checksummed ConfigMap (`<campaign>-evidence`, key
   `evidence.json`) listing every grant with its decision, reviewer,
   timestamp and final outcome (`Kept`, `Revoked`, `ExpiredKept`,
   `ExpiredRevoked`, `ManualActionRequired` with the reason, `StillGranted`
   or `NotConfirmed`, see [Revoked means gone](#revoked-means-gone)). Snapshot
   and evidence survive the deletion of the campaign CR.

### Revoked means gone

A binding can be managed by something else, a policy, a Helm release or a GitOps tool, which creates it again after the
controller has removed it. So the report does not say "Revoked" because a delete succeeded, it says it after a second look:

- Once all revocations are applied, the review waits `revocations.confirmAfter` (5 minutes by default), in
  `status.confirmation`. Then the controller lists the bindings from the apiserver, not from its cache, and looks for the
  same access: the same subject with the same role in the same place, through the reviewed binding or any other one.
- **While the review runs**, a binding that came back is removed once more, and the wait starts again. If it comes back
  again it is not fought over: the grant is reported as `StillGranted`, with the binding that gives it and what manages it.
  A binding of another name is never removed, it was not reviewed; the grant is `StillGranted` and names it.
- If the bindings cannot be listed, the review stays open and says why. After one hour it closes, and those grants are
  `NotConfirmed`. Neither outcome is counted as revoked, in the report, the status or the page.
- The report says when it was checked and what was not: access through a group, and access through other roles.
- **After the close nothing is ever removed.** For `revocations.laterLookPeriod` (30 days by default, `0s` switches it off)
  the controller looks again every hour and lists in `status.laterLook` which revoked rights are held again, since when
  and through which binding. That can be wanted, somebody may have granted the right anew, so it is stated as a fact, with
  one event per return. The report does not change.

To end such a right, end it where it is managed. Each grant shows **Managed by** before anybody decides: the
binding's controlling owner, else its label `app.kubernetes.io/managed-by`, and as detail the first of `revocations.managedByDetailKeys` it carries.
`portal.managedByHints` adds your own words for each of them, for example whom to ask:

```yaml
portal:
  managedByHints:
    - by: Helm
      text: Change the values of the release, then upgrade it.
    - by: kyverno
      detail: team-readers        # only for this policy
      text: Take the person out of the team.
```

**Going back to an earlier version.** An earlier version ignores the new fields. Go back when no review is waiting
(`status.confirmation`) and no audit record is waiting, and keep the CRDs of this version: the earlier ones do not know
the step `held` in a stored audit record.

### A review name is used once

Because the snapshot and the report outlive their campaign, its name stays taken. A review uses only its own
snapshot, report and decisions:

- Both ConfigMaps carry the uid of their campaign (annotation `accessreview.krateo.io/campaign-uid`). One written by
  an earlier version carries none and belongs to the campaign unless it is older than it.
- A new review whose name belongs to the kept snapshot, report or decisions of another one does not start: no
  snapshot, no revocation, no report, and nothing of the other review is changed. `status.blockedReason` says so.
  Start a new review with another name. The blocked one can stay, it changes nothing; when a cluster administrator
  deletes it, the other review's records stay.
- A decision counts only if it was created after its campaign (the same second counts). Older ones with its name keep
  a review from starting; a review that has its snapshot goes on and lists them in `status.ignoredDecisions`. Whoever
  applies a campaign and its decisions from one file creates the campaign first.
- After a restore that creates the objects anew, a campaign has a new uid, so it can be blocked in the same way.
  Start a new review with another name; the restored report stays readable in its ConfigMap. A restore of the whole
  cluster store keeps the uids and changes nothing.

See [`examples/campaign.yaml`](examples/campaign.yaml).

## Status

`kubectl get accessreviewcampaigns` shows phase, grant counts, decisions
and deadline; `status` carries the references (and checksum) of the
snapshot and evidence ConfigMaps, and `status.manualActions` lists the
revocations decided but left to a human (binding, role, subject, reason).

## Install

```sh
helm install access-review-crds oci://ghcr.io/krateo-platformops/charts/access-review-crds --version <x.y.z> -n krateo-system
helm install access-review oci://ghcr.io/krateo-platformops/charts/access-review --version <x.y.z> -n krateo-system
```

The `AccessReviewCampaign` CRD ships in its own chart, **`access-review-crds`**
(`helm/access-review-crds/`), the platform's `<name>-crds` convention: the CRD
is a template there, so every release upgrades it (Helm installs a chart's
`crds/` directory once and never upgrades it). Install it **first, at the same
version** as `access-review`: one release tag publishes both charts with the
same version. The `access-review` chart ships no CRD since the CRD chart was
introduced (releases up to 0.1.6 carried it in `crds/`). The CRD carries
`helm.sh/resource-policy: keep`, so uninstalling `access-review-crds` (by helm,
or by Krateo deleting its composition) leaves the CRD, and every
`AccessReviewCampaign`, in place; delete the CRD by hand to remove them.

### Upgrading an install that has the CRD from `crds/`

A CRD that Helm installed from the old chart's `crds/` directory is not owned
by any release, so the first `helm install`/`upgrade` of `access-review-crds`
over it fails with `CustomResourceDefinition "accessreviewcampaigns.accessreview.krateo.io"
... exists and cannot be imported into the current release`. Adopt it into the
`access-review-crds` release first (no data loss, the CRD is not recreated):

```sh
kubectl label crd accessreviewcampaigns.accessreview.krateo.io app.kubernetes.io/managed-by=Helm --overwrite
kubectl annotate crd accessreviewcampaigns.accessreview.krateo.io \
  meta.helm.sh/release-name=access-review-crds meta.helm.sh/release-namespace=krateo-system --overwrite
```

The release name and namespace must be the ones the `access-review-crds`
release is installed with. Helm 3.17+ can do the same with
`helm install/upgrade --take-ownership`. Krateo's composition controller
(the installer path) upgrades component charts with Helm's take-ownership, so
it adopts the existing CRD on its own; the step above is for plain-helm
installs. No install needs it today: the component is new to the installer.

The `access-review` chart ships the controller `Deployment` and the native RBAC it
needs (campaigns, role bindings, storage ConfigMaps, events, leader
election, and `bind` on the roles listed below). Values are validated by
`helm/access-review/values.schema.json`. Chart `version`, `appVersion` and
the image tag are all stamped from the release tag (`CHART_VERSION`
placeholder, `release-tag.yaml`); the image is pushed with the same tag
(`release-image.yaml`).

### Uninstalling

Deleting a campaign, and so its definition, waits for the controller, which first sends the audit records that are still
stored. So delete the campaigns while the controller runs:

```sh
kubectl delete accessreviewcampaigns --all     # returns when every record is sent
helm uninstall access-review -n krateo-system
helm uninstall access-review-crds -n krateo-system   # keeps the definitions
kubectl delete crd accessreviewcampaigns.accessreview.krateo.io accessreviewdecisions.accessreview.krateo.io accessreviewaudits.accessreview.krateo.io
```

If the first command does not return, `status` says what the campaign waits for. If there will be no endpoint any more, set
`otel.auditLogs: false`: the waiting records are then dropped.

**The controller was uninstalled first and a deletion hangs.** Install the controller again, with the same values. It sends
what is waiting and lets everything go, within about five minutes even if the definitions are already being deleted. Then
uninstall it.

**Only as the last resort, when the controller is gone for good** and cannot be installed again, take its finalizers away by
hand. The records that are still waiting are then lost. The admission rule has to be off first: while it is in force nobody
but the controller can release an `AccessReviewAudit`, also when the controller is not running. `helm uninstall access-review`
takes the rule away; if the chart stays installed, a platform administrator sets `admission.enabled: false`, which switches off
the rule for decisions as well.

<!-- by-hand -->
```sh
for kind in accessreviewcampaigns accessreviewaudits; do
  for name in $(kubectl get "$kind" -o name); do
    kubectl patch "$name" --type=merge -p '{"metadata":{"finalizers":null}}'
  done
done
```
<!-- end -->

### RBAC: the roles the controller may rebind

Revoking the last subject of a binding deletes it, and a delete is not
subject to RBAC escalation prevention. Revoking one subject of a binding
that keeps others is an **update**, and the apiserver allows it only to an
identity that may `bind` the referenced role (or that already holds every
permission in it). The chart grants the controller `bind` **only on a
listed set of roles**, never on all roles:

| value | renders | default |
|---|---|---|
| `rbac.rebindableClusterRoles` | `bind` on `clusterroles` with `resourceNames` in the controller ClusterRole. Covers ClusterRoleBindings and RoleBindings (any namespace) that reference those ClusterRoles. | the CMP's six predefined roles from `krateo-capability-roles`: `krateo-role-org-admin`, `krateo-role-tenant-admin`, `krateo-role-operator`, `krateo-role-read-only`, `krateo-role-auditor`, `krateo-role-tenant-reader` |
| `rbac.rebindableRoles` | per entry `{namespace, names}`: a Role `access-review-rebind` with `bind` on those `roles` and its RoleBinding, in that namespace only (the namespace must exist at install). | `[]` (the CMP's predefined roles are all ClusterRoles) |

A wildcard, an empty name or an empty `names` list fails the render (values
schema, and a template guard if the schema is skipped): an empty
`resourceNames` would mean every role. An empty `rebindableClusterRoles`
renders no `bind` rule at all. The controller receives the same lists
(`ACCESS_REVIEW_REBINDABLE_CLUSTER_ROLES`, `ACCESS_REVIEW_REBINDABLE_ROLES`)
and attempts an update only on bindings referencing a listed role; for any
other role the revocation is recorded as a manual action
(`status.manualActions`, evidence outcome `ManualActionRequired`, a
`RevocationNeedsManualAction` warning event and a `denied` audit record at
close) and the campaign still applies every other decision and closes. If
an assembly renames the capability roles, keep this list in step.

## Running campaigns from the portal

`portal.enabled=true` ships the **Access reviews** page (needs the portal's widget CRDs, `frontend-crds`, in
the cluster, so it is off by default):

**Languages.** Every text of the page has a catalog key (`app.access-reviews.*`) beside its English text, including the state words, the counts and the sentences built from a campaign's data; `helm/access-review/tests/translation-keys.txt` lists them and `hack/test-keys.py` and `hack/test-portal.py` keep the keys and the English text in step. The portal shows the person's language from frontend 1.8.245 (the catalog entries); on an older portal, or where the catalog has no entry, the English text is shown as before. The `<field>Params` fields the keys use need frontend-crds 1.8.199 or later, and this chart already requires 1.8.232.

- `/access-reviews`: the campaigns (title, scope, state, decided of total, revoked, deadline) and a
  **Start review** form (namespaces, cluster-wide bindings, who to review, reviewers, deadline, what happens
  to grants nobody decided). The form creates the `AccessReviewCampaign` as the signed-in person.
- `/access-reviews/<campaign>`: the grants of the snapshot, waiting ones with **Approve** and **Revoke**
  (each asks for confirmation) while the campaign is `InReview`, then the decided ones. A decision is one new
  `AccessReviewDecision`, created as the signed-in person; the controller applies a revoke on its next poll.

Once a campaign is `Closed`, the same page shows its **report**:

- A warning at the top when any revocation could not be applied ("N revocations couldn't be applied and need a
  person"), with who still holds the access and what to do. It reads `status.manualActions`.
- One table with the outcome of every grant, in words: approved and kept, revoked, "nobody decided: kept" or
  "nobody decided: revoked" (by `onExpiry`), "revoke not applied: needs a person", still granted or not confirmed, with who decided, when,
  the comment and the reason. The table has the portal's own export (csv, json, pdf), a readable copy. The
  pending list is gone once the campaign is closed.
- The report's **sha256** (the annotation `accessreview.krateo.io/sha256` on the ConfigMap), and the one command
  that prints the hash of the ConfigMap's own text, for an auditor to compare:
  `kubectl -n <storageNamespace> get configmap <campaign>-evidence -o jsonpath='{.data.evidence\.json}' | sha256sum`.
  Under it, closed by default, the report's text, in one of two forms. The text holds what people without admin
  rights choose (a subject's name, a comment), and the Markdown widget renders images and links, so shown as
  Markdown it would load an address of their choice in an administrator's browser. With a portal at frontend
  1.8.232 or later the widget is set `plain`: the text is shown as text, nothing in it is interpreted, and **Copy**
  and **Download** (a `.json` file) give the string unchanged, so the downloaded file's sha256 is the checksum shown
  (the kubectl command is the second way to the same hash). On an older portal the Markdown widget has no `plain`
  field, and the apiserver would drop it without an error, so the chart looks the widget's CRD up when it renders
  and, when the CRD has no `plain` (or is absent, or there is no cluster to ask, as in an offline `helm template`),
  shows the text in a code block instead, with no Download, and the page says so in one line. A text in a code
  block is literal, but its Download would carry the fence and never hash to the checksum.
  Rendered by core-provider 2.13.183 (measured, `hack/e2e-core-provider-report-form.sh`), the lookup works with no
  extra grant: core-provider derives get, list and watch on that one CRD for the composition. A portal moved to the
  newer CRD changes the report widget to the plain form on the composition's next resync (within a minute at the
  default), with nothing touched. With a plain `helm install` the form is fixed at render time, so it changes only
  at the next `helm upgrade`.
  The page cannot compute the hash itself; it compares the two copies the
  controller recorded (the annotation and `status.evidenceSHA256`) and says so when they differ, when the report
  cannot be read, or when the campaign names none. It never shows an empty table without saying why.
- The report holds the reviewers' comments and the usernames of the people reviewed, in free text. They are
  shown to everybody who may read the page (`portal.readerGroups`). Reading the ConfigMap itself is a separate
  grant (`rbac.admin.groups`): a reader outside it is told the report could not be read.
- The report is one key of one ConfigMap, so the apiserver's 1 MiB limit applies to it. A report costs about
  760 bytes per grant with short names and about 2 KiB with names at the Kubernetes limits (measured, see
  `internal/report/size_test.go`), so a review of about a thousand grants is near it. When the snapshot would be
  taken the controller estimates the finished report, with room for a comment on every grant, and refuses a review
  that would use more than 80% of the limit, before anyone has reviewed anything. The reason is in
  `status.blockedReason` and in the condition, and the page shows it first ("This review cannot go on": how many
  grants are in scope, how many fit, and to split the review: by namespaces, by who is reviewed, or the cluster-wide
  bindings on their own); the list says "Open (blocked)". It is
  not an error, so it is not retried with back-off: the check is repeated at the poll interval and the campaign
  moves on by itself once it fits. A campaign that was already running, or whose comments are longer than the
  estimate allows for, and whose finished report does not fit, is handled the same way: nothing is created, the
  campaign stays open and `status.blockedReason` says so. Keep such a campaign as the record (its snapshot and
  every decision stay), and review the same scope again in smaller parts. Revocations are applied before the
  report is attempted, including those of grants nobody decided at an `onExpiry: Revoke` deadline. A comment is at most 256 characters.

Everything the page does is done **as the signed-in person**, so that person needs the verbs. `rbac.admin`
(on by default, also without the portal) grants them to `rbac.admin.groups` (default `admins`) and nobody
else:

| renders | grants |
|---|---|
| ClusterRole `access-review-campaign-admin` + binding | `create`, `get`, `list`, `watch` on `accessreviewcampaigns` and on `accessreviewdecisions`. No `patch`, no `update`, no `delete`, no status: a decision is not written into the campaign, and is never changed. |
| Role `access-review-report-reader` + binding, in `portal.storageNamespace` (default `krateo-system`, must exist at install) | `get` on `configmaps` (no list, no watch): the snapshot and evidence ConfigMaps, whose names are `<campaign>-snapshot` and `<campaign>-evidence`. |
| Role + RoleBinding `<group>-read-access-reviews-pages` (a group that is not a legal object name, such as `/acme/dev`, is named `<sanitised>-<8 hex of its sha256>` instead; the subject keeps it verbatim) in `portal.namespace`, with the portal on | `get`, `list` on the widgets and `get` on the RESTActions, for each of `portal.readerGroups` (default `admins`; `tenants`, `system:*`, `*` and `""` are refused). Every page object renders in that namespace, which the chart creates, never beside the portal shell, whose Role lets every signed-in tenant read widgets. |

The grants are cluster-scoped, so list platform administrator groups only: `system:*` groups, a wildcard and an
empty name fail the render, and a tenant group is never bound. `rbac.admin.enabled=false` renders none of it.
The Start review form creates every campaign with `storageNamespace: <portal.storageNamespace>`.

### Decisions: one object each, attested by admission

A decision is an `AccessReviewDecision` (cluster-scoped, create-only for administrators), not an element of an
array on the campaign. Two reviewers deciding at the same moment create two objects, so neither can overwrite
the other (a merge patch of `spec.decisions` replaces the array, and snowplow's actions cannot send a JSON
Patch: the body of a form or table action is always an object). Its name is `<campaign>-<grantID>`, so a grant
has at most one decision and a second one is refused as already existing. The time of a decision is the
object's `creationTimestamp`.

The reviewer is attested by the apiserver, not claimed by the browser. `admission.enabled` (default true,
Kubernetes 1.30 or later) ships three `ValidatingAdmissionPolicy` objects with bindings:

- an `AccessReviewDecision` is accepted only if `spec.reviewedBy` equals the authenticated requester's
  username (`request.userInfo.username`), it is named `<campaign>-<grantID>`, and it is never changed;
- a decision written into a campaign (`spec.decisions`) is accepted only if it was already there or its
  `reviewedBy` is the requester;
- an `AccessReviewAudit` is written by the controller only. The cluster's garbage collector may delete it and change its
  metadata, never its content; set `admission.garbageCollectors` if yours works under another username than the two
  Kubernetes uses.

Admission cannot read the campaign's snapshot, so the assigned reviewer is enforced by the controller: it
applies a decision only when `reviewedBy` is the reviewer assigned to that grant (the snapshot's `reviewer`),
the grant is in the snapshot and the decision is not older than the campaign, and lists every other decision it read
in `status.ignoredDecisions`. The page
offers Approve and Revoke on a grant only to its assigned reviewer, and does not show an ignored decision as
decided. The controller reads decisions with an uncached list, because a revocation is decided on them.

Reviewers must be able to create decisions, which this chart grants only to `rbac.admin.groups`: a reviewer
named in a campaign who is not in those groups cannot decide from the portal.

## Audit records

The controller sends one OTLP audit record for each write it makes, using
[`krateo-platformops/audit`](https://github.com/krateo-platformops/audit)
v0.30.0, schema v1, writer class `controller`. Records go out by default: the chart's `otel.auditLogs`
(default `true`) sets `OTEL_AUDIT_LOGS_ENABLED`, and `otel.endpoint` (default empty, which is
`http://$(HOST_IP):4318`, the OpenTelemetry agent on the pod's own node) sets the OTLP endpoint. Traces are a
separate switch, `otel.tracing` (default `false`). An installation that already sets any of these names in
`extraEnv` keeps its value: a name set there is not rendered a second time. `otel.auditLogs: false` always
renders `OTEL_AUDIT_LOGS_ENABLED=false`, which wins over `OTEL_ENABLED=true` in `extraEnv`; that master switch
also switches traces on, so `otel.tracing` is not rendered as "false". The chart's `HOST_IP` is placed before
`extraEnv`, and its endpoint after it, so an `extraEnv` entry with only `HOST_IP`, or only an endpoint that uses
`$(HOST_IP)`, works. Every record names the controller's version as `service.version` (also `--version`).

**Delivery.** The controller stores each record before it sends it, in the `AccessReviewAudit` of the campaign: first the step
is stored, then the change is made, then the record is sent. A record therefore survives a restart, and an endpoint that is
away for hours or days holds no review up. A failed request is repeated after 1 second, then after longer and longer waits, up
to one minute; the log says at most once every ten minutes that records are waiting, and why.

- **Twice.** A record can arrive twice, when the controller ends between the answer and its note of it. Both carry the same
  `krateo.audit.request_id`. The time of a record is the time of its step, not of its sending. A record sent by a later
  process than the one that made the step names no trace.
- **Unknown.** When the controller ended between a change and its answer, and the subject is no longer in the binding, the
  record says `krateo.audit.outcome` `unknown`.
- **More than one attempt.** The first failed attempt at a revocation is stored; when it has been sent, the next one takes its
  place. Attempts in between, and whatever follows when a revoked grant is given back, go out at once and are not stored; one that is
  not accepted is counted and logged as lost. When the controller ends before such a record is sent, it is not sent again: the
  stored step of that grant and the report still say what became of it.
- **A refused record.** A record the endpoint refuses for its content (400, 413, 422 or a partial success) is not sent again,
  and holds up no other. It is counted in `krateo_audit_records_lost_total{reason}` and logged.
- **The store does not take the step.** The change waits and is tried again, but removing access does not wait forever: two
  minutes after the first failed write of a campaign, or when the decision is ten minutes old, the campaign goes on and its
  records are sent from memory. They are counted in `krateo_audit_steps_unstored_total` and in `status.audit.notStorable`.
- **Deleting a campaign.** The campaign stays until all its records are accepted; the `Synced` condition says how many are
  waiting. After five minutes it goes all the same if its records cannot be stored, or if its definition is being deleted; the
  log and `krateo_audit_records_lost_total{reason="dropped"}` say how many were not sent.
- **`otel.auditLogs: false`** drops the waiting records of **all** campaigns when the controller starts, with one warning for
  each campaign that has their number. That is also the way to delete a campaign when there will be no endpoint any more.
- `status.audit` has the counts: `stored`, `sent` and `notStorable`. They are renewed when the campaign is reconciled.

Alert on a rate above zero of `krateo_audit_records_lost_total` and `krateo_audit_steps_unstored_total`. The reasons of the
first are `dropped`, `rejected`, `http_<status>`, and for the few records sent without being stored also
`connection_refused`, `timeout`, `name_not_resolved`, `temporary_status` and `other`. No log line has the endpoint, headers
or a record. Failed traces get their own sentence. The collector routes the records to `krateo_audit`. A review does not
depend on its records: the snapshot and the report ConfigMaps hold what was reviewed and decided.

The decision of a review is recorded with the library's own fields, one `campaign.decide` record per decided grant, written
once, when the evidence report closes the campaign: `krateo.audit.review.decision` (`keep` or `revoke`),
`krateo.audit.review.decided_by`, the binding as the object, the one subject of the grant
(`krateo.audit.review.subject_kind`, `subject_name`, and `subject_namespace` for a ServiceAccount) and, for a User only, the
person as `krateo.audit.affected_user.name`. `decided_by` is `person` for an AccessReviewDecision (attested at admission: the
person is the actor, class human, and the decision object is the cause), `person_unattested` for a decision written into
`spec.decisions` (the controller is the actor, the campaign the cause, and the name written there is recorded nowhere), and
`deadline` for a grant nobody decided at the end (`onExpiry`, revoke or keep: the controller is the actor, the campaign the
cause). A reviewer's comment is free text and stays in the evidence report; it is not in the record.

| `krateo.action` | write | verb | outcomes | body (closed set) |
|---|---|---|---|---|
| `campaign.snapshot` | create the snapshot ConfigMap | `create` | success, failure | `snapshot recorded`, `snapshot failed` |
| `revoke.binding` | none: the second look found the grant held after its revocation; once, with the report | none | failure, no method or status | `role still held after the grant was revoked` |
| `revoke.binding` | delete a binding, or remove subjects from it | `delete`, `update` | success, failure, unknown; `denied` (verb `update`) for a revocation the controller declines, the role not being rebindable, once at close | `grant revoked`, `grant revocation failed`, `grant revocation: outcome unknown`, `denied: role not rebindable` |
| `campaign.evidence` | create the evidence ConfigMap, which closes the campaign | `create` | success, failure | `evidence report recorded`, `evidence report failed` |
| `campaign.remove` | the campaign CR is deleted; the snapshot and evidence ConfigMaps are **kept** | `delete` | `denied`, `krateo.audit.denial_reason` `kept_resource_policy`, one per kept ConfigMap; no request sent, so no method or status | none: the reason is the key |

- **Scope.** Records go out under the instrumentation scope
  `github.com/krateo-platformops/access-review/audit` (`auditing.Scope`): this
  component's population in the live `krateo_audit` queries.
- **Actor.** `user.name` is the controller's own ServiceAccount,
  `system:serviceaccount:<ns>:<name>`, actor class `controller`. The chart
  hands both parts to the process through the downward API (`POD_NAMESPACE`,
  `POD_SERVICE_ACCOUNT`). Without them, records are marked
  `krateo.audit.incomplete=actor`, never attributed to a guess.
- **Affected user.** A revoked User or ServiceAccount subject goes in
  `krateo.audit.affected_user.name`, never in `user.name` or the body. A Group
  grant names no affected user. The binding identifies it, and the evidence
  report records the group.
- **Content hash.** The snapshot and evidence creates carry
  `krateo.audit.object_ref.content_sha256` (`c1:<sha256>`), computed with the
  library's canonicaliser (`audit.ContentSHA256`) over the ConfigMap as sent,
  before the create: it anchors what the evidence said even after the
  ConfigMap is gone. Never on a Secret. A denied record carries no status code
  (no authority answered).
- **Cause.** Every row carries `cause_ref`. A revocation that a person decided
  names the `AccessReviewDecision` that led to it (its uid and generation), one
  decision for each grant, so two subjects of one binding name their own: a
  reader joins it over the uid to the signed request row of the write that
  created the decision, which names the person. The snapshot, the evidence
  report, a kept deletion, a revocation by the deadline (`onExpiry: Revoke`)
  and a decision written in `spec.decisions` (no object of its own) name the
  campaign reconciled, at the generation reconciled.
- **Target.** `object_ref` is the object written (the binding or the
  ConfigMap), with its uid and the resourceVersion read. `krateo.audit.preview`
  comes from the target Namespace's `krateo.io/purpose` label, read from the
  apiserver (the chart grants `get` on `namespaces` for this only).
- **What is not recorded (excluded writes).** A reconcile that writes
  nothing, and a planned revocation found already in effect, are counted, never
  recorded: `krateo_audit_writes_excluded_total{krateo_action,reason}` on
  `:8080/metrics`, with `reason` `unchanged` or `already_applied`. The library's
  own counters (`krateo_audit_records_incomplete_total`,
  `krateo_audit_recorded_marker_unattached_total`) are served there too.
- **Once each.** A campaign's deletion records each kept ConfigMap once
  (`status.removalRecordedAt`), then the finalizer comes off; if a kept
  ConfigMap cannot be read, nothing is recorded and the deletion is retried.
  A binding update the apiserver refused is recorded once and left to a human
  (`status.refusedRevocations`, listed in `status.manualActions`), never
  attempted again. Grants the controller revoked itself
  (`status.appliedRevocations`) are not counted as found already in effect on
  later passes.
- **Method.** `http.request.method` is on a write that was sent (success or
  failure); a `denied` record (kept, or a role the controller may not bind)
  carries none.
- `campaign.close` is retired. It was a second record for the same evidence
  create.

Each site is tested through the real Logs SDK (`internal/controllers/campaign/audit_test.go`):
conformance, the falsifier, sentinel identities and tokens kept out of the body and
attributes, and the recorded span marker. Every record is also exported over
OTLP/HTTP and checked with `go tool auditschema check -writer controller`
(`auditschema_test.go`).

## Development

```sh
make generate   # deepcopy + CRD manifests (crds/, copied into helm/access-review-crds/templates)
make build      # compile
make test       # unit + chart tests (the chart tests need helm on PATH)
make lint-charts  # helm lint --strict + render of both charts
make test-integration  # envtest: admin client, and the controller SA with only the chart's RBAC
make run        # run locally against the current kubeconfig
```
