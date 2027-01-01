// Package report defines the campaign snapshot and evidence report shapes.
// Both are stored as JSON in ConfigMaps so that the portal (snowplow
// RESTActions/widgets) can render the reviewer UI and auditors can consume
// the evidence without talking to the controller.
package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
)

// Snapshot data keys inside the snapshot/evidence ConfigMaps.
const (
	SnapshotKey = "grants.json"
	EvidenceKey = "evidence.json"

	// ChecksumAnnotation carries the sha256 of the evidence payload on the
	// evidence ConfigMap (tamper-evidence).
	ChecksumAnnotation = "accessreview.krateo.io/sha256"

	// CampaignLabel binds snapshot/evidence ConfigMaps to their campaign.
	CampaignLabel = "accessreview.krateo.io/campaign"

	// CampaignUIDAnnotation says which review a snapshot/evidence ConfigMap
	// belongs to: the uid of its campaign. The label carries only the name.
	CampaignUIDAnnotation = "accessreview.krateo.io/campaign-uid"
)

// Grant outcomes recorded in the evidence report.
const (
	OutcomeKept           = "Kept"
	OutcomeRevoked        = "Revoked"
	OutcomeExpiredKept    = "ExpiredKept"
	OutcomeExpiredRevoked = "ExpiredRevoked"

	// OutcomeManualActionRequired: the grant was to be revoked (by decision
	// or on expiry) but the controller could not apply it, because removing
	// the subject means updating a binding whose role the controller may not
	// bind. The grant is still live; ManualActionReason says what to do.
	OutcomeManualActionRequired = "ManualActionRequired"

	// OutcomeStillGranted: the second look, made before the report, found
	// the subject with the same role in the same place, through the binding
	// that was reviewed or through another one (GrantedBy).
	OutcomeStillGranted = "StillGranted"

	// OutcomeNotConfirmed: the grant was revoked, and the second look could
	// not read whether the subject still has the role.
	OutcomeNotConfirmed = "NotConfirmed"
)

// RevocationNote says what "Revoked" means in the report. The portal page shows the same words.
const RevocationNote = "For every revoked grant it was checked that the user, group or service account no longer has the same role in the same place, " +
	"through this binding or another one. Not checked: access through a group, and access through other roles."

// Length limits of what is copied from a binding's labels and annotations.
const (
	maxManagedBy       = 63
	maxManagedByDetail = 128
)

// A ManagedBy names what keeps a binding, as the binding itself says it. Both fields empty: the binding does not say.
type ManagedBy struct {
	By     string `json:"by,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// NewManagedBy shortens the values to what a report holds.
func NewManagedBy(by, detail string) *ManagedBy {
	return &ManagedBy{By: shorten(by, maxManagedBy), Detail: shorten(detail, maxManagedByDetail)}
}

func shorten(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// A Binding names a binding other than the one that was reviewed.
type Binding struct {
	Kind      string     `json:"kind"`
	Namespace string     `json:"namespace,omitempty"`
	Name      string     `json:"name"`
	ManagedBy *ManagedBy `json:"managedBy,omitempty"`
}

// A RevocationCheck is the second look at the revoked grants.
type RevocationCheck struct {
	// CheckedAt: when it was made (RFC3339).
	CheckedAt string `json:"checkedAt"`

	// Note: what was checked and what was not.
	Note string `json:"note"`

	// Unread: why some bindings could not be read. Those grants have the outcome NotConfirmed.
	Unread string `json:"unread,omitempty"`
}

// A RoleRef identifies the role granted by a binding.
type RoleRef struct {
	APIGroup string `json:"apiGroup,omitempty"`
	Kind     string `json:"kind"`
	Name     string `json:"name"`
}

// A GrantRecord is one reviewable grant of the snapshot: a single
// (binding, subject) pair. User subjects are direct grants; Group subjects
// capture group memberships granted through RBAC.
type GrantRecord struct {
	// ID: stable identifier of the grant within the campaign.
	ID string `json:"id"`

	// BindingKind: RoleBinding or ClusterRoleBinding.
	BindingKind string `json:"bindingKind"`

	// Namespace of the binding (empty for ClusterRoleBindings).
	Namespace string `json:"namespace,omitempty"`

	// Name of the binding.
	Name string `json:"name"`

	// RoleRef: the role granted.
	RoleRef RoleRef `json:"roleRef"`

	// SubjectKind: User, Group or ServiceAccount.
	SubjectKind string `json:"subjectKind"`

	// SubjectName: name of the subject.
	SubjectName string `json:"subjectName"`

	// SubjectNamespace: namespace of the subject (ServiceAccounts only).
	SubjectNamespace string `json:"subjectNamespace,omitempty"`

	// Reviewer assigned to this grant.
	Reviewer string `json:"reviewer"`

	// ManagedBy: what keeps the binding, as it said when the snapshot was
	// taken. Absent in a snapshot of an earlier version.
	ManagedBy *ManagedBy `json:"managedBy,omitempty"`
}

// GrantID computes the stable id of a grant from its identity fields.
func GrantID(bindingKind, namespace, name, subjectKind, subjectNamespace, subjectName string) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%s|%s|%s|%s|%s|%s",
		bindingKind, namespace, name, subjectKind, subjectNamespace, subjectName))
	return hex.EncodeToString(sum[:])[:16]
}

// An EvidenceGrant is a grant enriched with its decision and final outcome.
type EvidenceGrant struct {
	GrantRecord `json:",inline"`

	// Decision: Approve or Revoke (empty when no decision was recorded).
	Decision string `json:"decision,omitempty"`

	// ReviewedBy: who took the decision (SystemReviewer on expiry).
	ReviewedBy string `json:"reviewedBy,omitempty"`

	// ReviewedAt: when the decision was taken (RFC3339).
	ReviewedAt string `json:"reviewedAt,omitempty"`

	// Comment: reviewer justification.
	Comment string `json:"comment,omitempty"`

	// Outcome: Kept, Revoked, ExpiredKept, ExpiredRevoked,
	// ManualActionRequired, StillGranted or NotConfirmed.
	Outcome string `json:"outcome"`

	// ManualActionReason: set when Outcome is ManualActionRequired.
	ManualActionReason string `json:"manualActionReason,omitempty"`

	// GrantedBy: set when Outcome is StillGranted and another binding than
	// this one grants the role.
	GrantedBy *Binding `json:"grantedBy,omitempty"`
}

// An EvidenceSummary aggregates the campaign outcomes.
type EvidenceSummary struct {
	TotalGrants    int `json:"totalGrants"`
	Kept           int `json:"kept"`
	Revoked        int `json:"revoked"`
	ExpiredKept    int `json:"expiredKept"`
	ExpiredRevoked int `json:"expiredRevoked"`

	// ManualActionRequired: revocations decided (or due on expiry) that the
	// controller did not apply; those grants are still live.
	ManualActionRequired int `json:"manualActionRequired"`

	// StillGranted: grants to revoke that the second look found granted.
	StillGranted int `json:"stillGranted,omitempty"`

	// NotConfirmed: revoked grants that the second look could not read.
	NotConfirmed int `json:"notConfirmed,omitempty"`
}

// An Evidence is the report written when a campaign closes.
type Evidence struct {
	// Campaign: name of the AccessReviewCampaign.
	Campaign string `json:"campaign"`

	// Title and Description of the campaign.
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`

	// Reviewers assigned to the campaign.
	Reviewers []string `json:"reviewers"`

	// SnapshotAt: when the grants-in-scope snapshot was taken (RFC3339).
	SnapshotAt string `json:"snapshotAt"`

	// Deadline of the campaign (RFC3339, empty if none).
	Deadline string `json:"deadline,omitempty"`

	// OnExpiry behavior configured for undecided grants.
	OnExpiry string `json:"onExpiry"`

	// ClosedAt: when the campaign closed and this report was generated (RFC3339).
	ClosedAt string `json:"closedAt"`

	// Summary of the outcomes.
	Summary EvidenceSummary `json:"summary"`

	// RevocationCheck: the second look at the revoked grants. Absent when
	// there was none to look at, and in a report of an earlier version.
	RevocationCheck *RevocationCheck `json:"revocationCheck,omitempty"`

	// Grants: every grant of the snapshot with decision and outcome.
	Grants []EvidenceGrant `json:"grants"`
}

// Marshal serializes the evidence deterministically (grants sorted by id)
// and returns the payload together with its sha256 checksum.
func (e *Evidence) Marshal() (payload []byte, sha string, err error) {
	sort.Slice(e.Grants, func(i, j int) bool { return e.Grants[i].ID < e.Grants[j].ID })
	payload, err = json.MarshalIndent(e, "", "  ")
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(payload)
	return payload, hex.EncodeToString(sum[:]), nil
}

// UnmarshalEvidence parses an evidence payload.
func UnmarshalEvidence(data []byte) (*Evidence, error) {
	out := &Evidence{}
	if err := json.Unmarshal(data, out); err != nil {
		return nil, err
	}
	return out, nil
}

// MarshalGrants serializes the snapshot deterministically.
func MarshalGrants(grants []GrantRecord) ([]byte, error) {
	sort.Slice(grants, func(i, j int) bool { return grants[i].ID < grants[j].ID })
	return json.MarshalIndent(grants, "", "  ")
}

// UnmarshalGrants parses a snapshot payload.
func UnmarshalGrants(data []byte) ([]GrantRecord, error) {
	var out []GrantRecord
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out, nil
}
