package v1alpha1

import (
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	prv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Campaign phases (observed): a campaign moves Open → InReview → Closed.
const (
	// PhaseOpen means the campaign has been created and the snapshot of the
	// grants-in-scope has not been taken yet.
	PhaseOpen = "Open"

	// PhaseInReview means the snapshot has been taken, reviewers are
	// assigned, and the controller is collecting/applying decisions.
	PhaseInReview = "InReview"

	// PhaseClosed means every grant has been decided (or the deadline
	// expired), every revocation the controller may apply has been applied
	// (the others are listed in status.manualActions), the revoked grants
	// have been looked at a second time and the evidence report has been
	// emitted.
	PhaseClosed = "Closed"
)

// Reviewer decision values.
const (
	// DecisionApprove keeps the grant: the reviewer attested it is still needed.
	DecisionApprove = "Approve"

	// DecisionRevoke removes the grant: the controller deletes the
	// subject from the RoleBinding (and the RoleBinding itself once it
	// holds no more subjects).
	DecisionRevoke = "Revoke"
)

// Deadline expiry behaviors.
const (
	// ExpiryKeep leaves undecided grants untouched when the deadline
	// expires (they are recorded as expired-kept in the evidence report).
	ExpiryKeep = "Keep"

	// ExpiryRevoke revokes undecided grants when the deadline expires
	// (recorded as expired-revoked in the evidence report).
	ExpiryRevoke = "Revoke"
)

// SystemReviewer is recorded as the reviewer of decisions taken
// automatically by the controller on deadline expiry.
const SystemReviewer = "system:deadline"

// A CampaignScope selects the grants (RoleBindings and, optionally,
// ClusterRoleBindings) that are snapshotted when the campaign opens. Each
// (binding, subject) pair in scope becomes one reviewable grant: User
// subjects are direct grants, Group subjects capture group memberships.
type CampaignScope struct {
	// Namespaces: namespaces scanned for RoleBindings. If empty, all
	// namespaces are scanned.
	// +optional
	Namespaces []string `json:"namespaces,omitempty"`

	// LabelSelector: restrict the snapshot to bindings matching this
	// label selector (e.g. only capability-derived bindings).
	// +optional
	LabelSelector *metav1.LabelSelector `json:"labelSelector,omitempty"`

	// IncludeClusterRoleBindings: also snapshot ClusterRoleBindings.
	// +optional
	IncludeClusterRoleBindings bool `json:"includeClusterRoleBindings,omitempty"`

	// SubjectKinds: subject kinds captured as grants. Defaults to
	// User and Group.
	// +optional
	// +kubebuilder:validation:items:Enum=User;Group;ServiceAccount
	SubjectKinds []string `json:"subjectKinds,omitempty"`
}

// A ReviewerAssignment assigns a reviewer to (part of) the campaign scope.
// Grants are distributed deterministically (round-robin) among the
// reviewers whose namespace restriction matches the grant.
type ReviewerAssignment struct {
	// Name: canonical identifier of the reviewer (matches the platform
	// username used by the portal).
	Name string `json:"name"`

	// Namespaces: restrict this reviewer to grants living in these
	// namespaces. If empty, the reviewer can be assigned any grant
	// (including cluster-scoped ones).
	// +optional
	Namespaces []string `json:"namespaces,omitempty"`
}

// A ReviewDecision records the decision a reviewer took on a single grant
// of the snapshot. Decisions are appended by the portal (snowplow UI) and
// applied by the controller: Revoke deletes the grant, Approve keeps it.
type ReviewDecision struct {
	// GrantID: id of the grant in the campaign snapshot.
	GrantID string `json:"grantID"`

	// Decision: the reviewer decision.
	// +kubebuilder:validation:Enum=Approve;Revoke
	Decision string `json:"decision"`

	// ReviewedBy: who took the decision.
	// +optional
	ReviewedBy string `json:"reviewedBy,omitempty"`

	// ReviewedAt: when the decision was taken.
	// +optional
	ReviewedAt *metav1.Time `json:"reviewedAt,omitempty"`

	// Comment: optional reviewer justification (kept in the evidence report).
	// At most 256 characters, so that the size of the finished report can be bounded.
	// +kubebuilder:validation:MaxLength=256
	// +optional
	Comment string `json:"comment,omitempty"`
}

// An AccessReviewCampaignSpec defines an access review campaign: the scope
// to snapshot, the reviewers, the deadline and the collected decisions.
type AccessReviewCampaignSpec struct {
	// Title: human readable title of the campaign.
	// +optional
	Title string `json:"title,omitempty"`

	// Description: purpose of the campaign (kept in the evidence report).
	// +optional
	Description string `json:"description,omitempty"`

	// Scope: which grants are snapshotted when the campaign opens.
	// +optional
	Scope CampaignScope `json:"scope,omitempty"`

	// Reviewers: who reviews the grants. Grants are assigned
	// deterministically among matching reviewers.
	// +kubebuilder:validation:MinItems=1
	Reviewers []ReviewerAssignment `json:"reviewers"`

	// Deadline: when the campaign closes even if not every grant has been
	// decided. Undecided grants are handled according to onExpiry.
	// +optional
	Deadline *metav1.Time `json:"deadline,omitempty"`

	// OnExpiry: what happens to undecided grants when the deadline
	// expires: Keep (default) or Revoke.
	// +kubebuilder:validation:Enum=Keep;Revoke
	// +kubebuilder:default:=Keep
	// +optional
	OnExpiry string `json:"onExpiry,omitempty"`

	// StorageNamespace: namespace where the snapshot and the evidence
	// report ConfigMaps are stored.
	// +kubebuilder:default:=krateo-system
	// +optional
	StorageNamespace string `json:"storageNamespace,omitempty"`

	// Decisions: reviewer decisions written into the campaign itself. The portal does not use this field: it
	// creates one AccessReviewDecision per decision, which cannot lose a concurrent one and is attested by
	// admission. Decisions here are applied as written (whoever may patch a campaign may write them), and an
	// AccessReviewDecision for the same grant takes precedence.
	// +optional
	Decisions []ReviewDecision `json:"decisions,omitempty"`
}

// An ObjectRef locates a namespaced object.
type ObjectRef struct {
	// Namespace of the object.
	Namespace string `json:"namespace"`

	// Name of the object.
	Name string `json:"name"`
}

// A ManualAction is a revocation the controller decided but did not apply:
// removing one subject from a binding that keeps other subjects is an update
// of the binding, which the apiserver allows only if the controller may
// `bind` the referenced role. When the role is not one the controller is
// allowed to bind (chart values rbac.rebindableClusterRoles and
// rbac.rebindableRoles), the revocation is left to a human and listed here
// (and in the evidence report, with outcome ManualActionRequired) instead of
// blocking the campaign.
type ManualAction struct {
	// GrantID: id of the grant in the campaign snapshot.
	GrantID string `json:"grantID"`

	// BindingKind: RoleBinding or ClusterRoleBinding.
	BindingKind string `json:"bindingKind"`

	// Namespace of the binding (empty for ClusterRoleBindings).
	// +optional
	Namespace string `json:"namespace,omitempty"`

	// Name of the binding.
	Name string `json:"name"`

	// RoleKind: kind of the role the binding references (Role or ClusterRole).
	RoleKind string `json:"roleKind"`

	// RoleName: name of the role the binding references.
	RoleName string `json:"roleName"`

	// SubjectKind: User, Group or ServiceAccount.
	SubjectKind string `json:"subjectKind"`

	// SubjectName: name of the subject to remove from the binding.
	SubjectName string `json:"subjectName"`

	// SubjectNamespace: namespace of the subject (ServiceAccounts only).
	// +optional
	SubjectNamespace string `json:"subjectNamespace,omitempty"`

	// Reason: why the controller did not apply the revocation, and what to do.
	Reason string `json:"reason"`
}

// A ManagedBy names what keeps a binding, as the binding itself says it.
type ManagedBy struct {
	// By: the tool, from the controlling owner or the app.kubernetes.io/managed-by label.
	// +optional
	By string `json:"by,omitempty"`

	// Detail: the owner's name, or what in the tool made the binding (a policy, a release).
	// +optional
	Detail string `json:"detail,omitempty"`
}

// A Confirmation is the second look at the revoked grants, made before the report is written.
type Confirmation struct {
	// CheckAfter: when the second look is due. It moves on when another revocation is applied.
	// +optional
	CheckAfter *metav1.Time `json:"checkAfter,omitempty"`

	// FailingSince: since when the bindings cannot be read. Absent when they can.
	// +optional
	FailingSince *metav1.Time `json:"failingSince,omitempty"`

	// Message: why the second look could not be made.
	// +optional
	Message string `json:"message,omitempty"`
}

// A HeldGrant is a grant that was revoked and is held again after the campaign closed.
type HeldGrant struct {
	// GrantID: id of the grant in the campaign snapshot.
	GrantID string `json:"grantID"`

	// Since: when the binding that grants it was created, or, if the grant was seen gone after that, when it was first seen.
	Since metav1.Time `json:"since"`

	// BindingKind: RoleBinding or ClusterRoleBinding.
	BindingKind string `json:"bindingKind"`

	// Namespace of the binding (empty for ClusterRoleBindings).
	// +optional
	Namespace string `json:"namespace,omitempty"`

	// Name of the binding that grants the role now.
	Name string `json:"name"`

	// ManagedBy: what keeps that binding. Absent when the binding does not say.
	// +optional
	ManagedBy *ManagedBy `json:"managedBy,omitempty"`
}

// A LaterLook is the newest look at the revoked grants of a closed campaign. The report is not changed by it.
type LaterLook struct {
	// At: when the last complete look was made.
	// +optional
	At *metav1.Time `json:"at,omitempty"`

	// TriedAt: when the last look was tried.
	// +optional
	TriedAt *metav1.Time `json:"triedAt,omitempty"`

	// Message: why the last look could not read everything. What it could not read is as the look before found it.
	// +optional
	Message string `json:"message,omitempty"`

	// HeldAgain: the revoked grants that are held again.
	// +optional
	HeldAgain []HeldGrant `json:"heldAgain,omitempty"`
}

// An AccessReviewCampaignStatus represents the observed state of a campaign.
type AccessReviewCampaignStatus struct {
	commonv1.ConditionedStatus `json:",inline"`

	// Phase: observed campaign phase (Open, InReview, Closed).
	Phase string `json:"phase,omitempty"`

	// TotalGrants: number of grants in the snapshot.
	TotalGrants *int `json:"totalGrants,omitempty"`

	// Decided: number of grants with a recorded decision.
	Decided *int `json:"decided,omitempty"`

	// Approved: number of grants approved (kept).
	Approved *int `json:"approved,omitempty"`

	// Revoked: number of grants a reviewer decided to revoke whose revocation is in effect: the subject is no longer
	// in the binding. A revocation that is still to apply, or that needs a person, is not counted.
	Revoked *int `json:"revoked,omitempty"`

	// NeedsPerson: number of revocations the controller does not apply itself, listed in manualActions. The subject
	// keeps the access until somebody removes it by hand.
	// +optional
	NeedsPerson *int `json:"needsPerson,omitempty"`

	// Pending: number of grants still awaiting a decision.
	Pending *int `json:"pending,omitempty"`

	// SnapshotRef: reference to the ConfigMap holding the immutable
	// snapshot of the grants-in-scope.
	SnapshotRef *ObjectRef `json:"snapshotRef,omitempty"`

	// EvidenceRef: reference to the ConfigMap holding the evidence report.
	EvidenceRef *ObjectRef `json:"evidenceRef,omitempty"`

	// BlockedReason: why the campaign cannot go on, in words for the person who started it. Set when the review is
	// too large for its report to be recorded (the snapshot is then not taken, or the finished report does not fit
	// in a ConfigMap); cleared when the campaign moves on. The controller does not retry in a loop: it re-checks at
	// its poll interval.
	// +optional
	BlockedReason string `json:"blockedReason,omitempty"`

	// EvidenceSHA256: sha256 checksum of the evidence report payload.
	EvidenceSHA256 string `json:"evidenceSHA256,omitempty"`

	// SnapshotAt: when the snapshot was taken.
	SnapshotAt *metav1.Time `json:"snapshotAt,omitempty"`

	// ClosedAt: when the campaign closed.
	ClosedAt *metav1.Time `json:"closedAt,omitempty"`

	// ManualActions: revocations decided but not applied by the controller,
	// because they need an update of a binding whose role the controller may
	// not bind. They do not block the campaign: it applies every other
	// decision and closes, recording these with outcome ManualActionRequired.
	// +optional
	ManualActions []ManualAction `json:"manualActions,omitempty"`

	// AppliedRevocations: ids of the grants whose revocation this controller
	// applied (the binding deleted, or the subject removed from it), each
	// recorded in the audit trail when it was applied. A later pass that
	// finds them gone does not count them as found already in effect.
	// +optional
	AppliedRevocations []string `json:"appliedRevocations,omitempty"`

	// RefusedRevocations: ids of the grants whose binding update the
	// apiserver refused (Forbidden). They are left to a human, listed in
	// manualActions, and never attempted again, so the refusal is recorded
	// once rather than on every poll.
	// +optional
	RefusedRevocations []string `json:"refusedRevocations,omitempty"`

	// RepeatedRevocations: ids of the grants that came back after they were revoked and were revoked a second time.
	// They are not revoked again: what the second look finds is in the report.
	// +optional
	RepeatedRevocations []string `json:"repeatedRevocations,omitempty"`

	// LastRevocationAt: when the last revocation was applied, or when all of them were first found in effect.
	// +optional
	LastRevocationAt *metav1.Time `json:"lastRevocationAt,omitempty"`

	// Confirmation: the second look at the revoked grants. Absent when nothing is waiting for it.
	// +optional
	Confirmation *Confirmation `json:"confirmation,omitempty"`

	// StillGranted: number of grants to revoke that the second look found granted, as the report says.
	// +optional
	StillGranted *int `json:"stillGranted,omitempty"`

	// NotConfirmed: number of revoked grants that the second look could not read, as the report says.
	// +optional
	NotConfirmed *int `json:"notConfirmed,omitempty"`

	// LaterLook: whether revoked grants are held again after the campaign closed.
	// +optional
	LaterLook *LaterLook `json:"laterLook,omitempty"`

	// IgnoredDecisions: decisions the controller read and did not apply, each as "<name>: <reason>" (a grant
	// that is not in the snapshot, or a reviewer who is not the one assigned to the grant). Capped at 50.
	// +optional
	IgnoredDecisions []string `json:"ignoredDecisions,omitempty"`

	// RemovalRecordedAt: when the controller, on the deletion of this
	// campaign, recorded the snapshot and evidence it keeps. Once it is set
	// the deletion has nothing left to do and the finalizer comes off.
	// +optional
	RemovalRecordedAt *metav1.Time `json:"removalRecordedAt,omitempty"`

	// Audit: how many audit records this campaign has. The records themselves are in the AccessReviewAudit of the same
	// name. Absent when audit records are off.
	// +optional
	Audit *AuditSummary `json:"audit,omitempty"`
}

// An AuditSummary counts the audit records of a campaign.
type AuditSummary struct {
	// Stored: records in the campaign's AccessReviewAudit.
	Stored int `json:"stored"`

	// Sent: records the OTLP endpoint accepted.
	Sent int `json:"sent"`

	// NotStorable: records the controller holds in memory only, because the AccessReviewAudit could not be written.
	NotStorable int `json:"notStorable"`
}

// +kubebuilder:object:root=true

// An AccessReviewCampaign runs an access review (re-certification)
// campaign: the controller snapshots the grants-in-scope (RoleBinding and
// ClusterRoleBinding subjects, including group memberships), reviewers
// record Approve/Revoke decisions through the portal, the controller
// applies revocations (revoke = delete the RoleBinding grant) and, once
// every grant is decided or the deadline expires, writes a report of the
// outcomes.
// +kubebuilder:printcolumn:name="PHASE",type="string",JSONPath=".status.phase"
// +kubebuilder:printcolumn:name="GRANTS",type="integer",JSONPath=".status.totalGrants"
// +kubebuilder:printcolumn:name="DECIDED",type="integer",JSONPath=".status.decided"
// +kubebuilder:printcolumn:name="REVOKED",type="integer",JSONPath=".status.revoked"
// +kubebuilder:printcolumn:name="NEEDS-PERSON",type="integer",JSONPath=".status.needsPerson"
// +kubebuilder:printcolumn:name="DEADLINE",type="string",JSONPath=".spec.deadline"
// +kubebuilder:printcolumn:name="READY",type="string",JSONPath=".status.conditions[?(@.type=='Ready')].status"
// +kubebuilder:printcolumn:name="SYNCED",type="string",JSONPath=".status.conditions[?(@.type=='Synced')].status"
// +kubebuilder:printcolumn:name="AGE",type="date",JSONPath=".metadata.creationTimestamp"
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,categories={accessreview,krateo}
// +kubebuilder:metadata:annotations="helm.sh/resource-policy=keep"
type AccessReviewCampaign struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AccessReviewCampaignSpec   `json:"spec"`
	Status AccessReviewCampaignStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// AccessReviewCampaignList contains a list of AccessReviewCampaign.
type AccessReviewCampaignList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AccessReviewCampaign `json:"items"`
}

// GetCondition of this AccessReviewCampaign.
func (mg *AccessReviewCampaign) GetCondition(ct prv1.ConditionType) prv1.Condition {
	return mg.Status.GetCondition(ct)
}

// SetConditions of this AccessReviewCampaign.
func (mg *AccessReviewCampaign) SetConditions(c ...prv1.Condition) {
	mg.Status.SetConditions(c...)
}

// GetItems of this AccessReviewCampaignList.
func (l *AccessReviewCampaignList) GetItems() []resource.Managed {
	items := make([]resource.Managed, len(l.Items))
	for i := range l.Items {
		items[i] = &l.Items[i]
	}
	return items
}
