package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// AuditFinalizer keeps an AccessReviewAudit until the controller has sent what it holds. A foreground deletion of the
// campaign removes its dependent objects while the campaign itself still waits.
const AuditFinalizer = "accessreview.krateo.io/audit-records"

// The steps an AccessReviewAudit holds.
const (
	// AuditStepCreated: the snapshot or the evidence report was written, or its write failed.
	AuditStepCreated = "created"
	// AuditStepKept: the campaign was deleted and the ConfigMap was kept.
	AuditStepKept = "kept"
	// AuditStepRevoked: the subject was removed from the binding. Written before the binding is changed, without an outcome.
	AuditStepRevoked = "revoked"
	// AuditStepRefused: the apiserver refused the change for good.
	AuditStepRefused = "refused"
	// AuditStepFailed: the change failed and is tried again.
	AuditStepFailed = "failed"
	// AuditStepDenied: the controller declined the change, the role not being rebindable.
	AuditStepDenied = "denied"
	// AuditStepHeld: the second look found the subject with the role after the revocation.
	AuditStepHeld = "held"
	// AuditStepDecided: the decision in effect when the campaign closed.
	AuditStepDecided = "decided"
)

// The states of the record of a step. A step without one is waiting to be sent.
const (
	// AuditDeliverySent: the OTLP endpoint accepted the record.
	AuditDeliverySent = "Sent"
	// AuditDeliveryLost: the record cannot be sent. It is counted and logged.
	AuditDeliveryLost = "Lost"
)

// An AuditCampaign names the campaign the records are about.
type AuditCampaign struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`

	// UID tells this campaign from another one of the same name.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	UID string `json:"uid"`
}

// An AuditStep is one record: something the controller did, when, and how it ended.
type AuditStep struct {
	// Step: what was done. Unique within its entry.
	// +kubebuilder:validation:Enum=created;kept;revoked;refused;failed;denied;held;decided
	Step string `json:"step"`

	// Time of the step, which is the time of its record however late it is sent.
	Time metav1.MicroTime `json:"time"`

	// Verb of the request.
	// +kubebuilder:validation:Enum=create;update;delete
	Verb string `json:"verb"`

	// Outcome: empty from before the request until its answer is known; unknown when the answer can no longer be known.
	// +kubebuilder:validation:Enum=success;failure;denied;unknown
	// +optional
	Outcome string `json:"outcome,omitempty"`

	// StatusCode of an answer that was an error.
	// +optional
	StatusCode int32 `json:"statusCode,omitempty"`

	// CampaignGeneration: generation of the campaign when the step was made.
	// +optional
	CampaignGeneration int64 `json:"campaignGeneration,omitempty"`

	// Delivery: empty while the record waits to be sent.
	// +kubebuilder:validation:Enum=Sent;Lost
	// +optional
	Delivery string `json:"delivery,omitempty"`
}

// An AuditConfigMap is the snapshot or the evidence report of the campaign, and what was done with it.
type AuditConfigMap struct {
	// +kubebuilder:validation:Enum=snapshot;evidence
	Role string `json:"role"`

	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	// +optional
	UID string `json:"uid,omitempty"`
	// +optional
	ResourceVersion string `json:"resourceVersion,omitempty"`

	// ContentSHA256 of the ConfigMap as it was sent.
	// +optional
	ContentSHA256 string `json:"contentSHA256,omitempty"`

	// Preview: whether the namespace is a preview sandbox. Absent when that could not be read.
	// +optional
	Preview *bool `json:"preview,omitempty"`

	// +listType=atomic
	Steps []AuditStep `json:"steps"`
}

// An AuditBinding is the binding a grant is in, as it was when the last step was made.
type AuditBinding struct {
	// +kubebuilder:validation:Enum=RoleBinding;ClusterRoleBinding
	Kind string `json:"kind"`
	// +optional
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	// +optional
	UID string `json:"uid,omitempty"`
	// +optional
	ResourceVersion string `json:"resourceVersion,omitempty"`
}

// An AuditSubject is the subject of a grant.
type AuditSubject struct {
	// +kubebuilder:validation:Enum=User;Group;ServiceAccount
	Kind string `json:"kind"`
	// +optional
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
}

// An AuditDecision is the decision in effect on a grant.
type AuditDecision struct {
	// +kubebuilder:validation:Enum=keep;revoke
	Value string `json:"value"`

	// By says who decided: a person through an AccessReviewDecision, a decision written into the campaign, or the deadline.
	// +kubebuilder:validation:Enum=person;person_unattested;deadline
	By string `json:"by"`

	// Person who decided, only when By is person.
	// +optional
	Person string `json:"person,omitempty"`

	// Name, UID and Generation of the AccessReviewDecision, only when By is person.
	// +optional
	Name string `json:"name,omitempty"`
	// +optional
	UID string `json:"uid,omitempty"`
	// +optional
	Generation int64 `json:"generation,omitempty"`
}

// An AuditGrant is one grant of the campaign, and what was done with it. The facts are stored once, for all its steps.
type AuditGrant struct {
	// ID of the grant in the campaign snapshot.
	// +kubebuilder:validation:MinLength=1
	ID string `json:"id"`

	Binding  AuditBinding  `json:"binding"`
	Subject  AuditSubject  `json:"subject"`
	Decision AuditDecision `json:"decision"`

	// Preview: whether the binding's namespace is a preview sandbox. Absent when that could not be read.
	// +optional
	Preview *bool `json:"preview,omitempty"`

	// +listType=atomic
	Steps []AuditStep `json:"steps"`
}

// The lists of an AccessReviewAudit are atomic: one managedFields entry for each item would roughly double the object.

// An AccessReviewAuditSpec holds all that the records of one campaign need, so they can be sent without the campaign.
type AccessReviewAuditSpec struct {
	// Campaign never changes.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="spec.campaign is not changed once it is set"
	Campaign AuditCampaign `json:"campaign"`

	// ConfigMaps: the snapshot and the evidence report.
	// +listType=atomic
	// +optional
	ConfigMaps []AuditConfigMap `json:"configMaps,omitempty"`

	// Grants with at least one step.
	// +listType=atomic
	// +optional
	Grants []AuditGrant `json:"grants,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:printcolumn:name="AGE",type="date",JSONPath=".metadata.creationTimestamp"
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:validation:XValidation:rule="self.metadata.name == self.spec.campaign.name",message="metadata.name must be spec.campaign.name"
// +kubebuilder:metadata:annotations="helm.sh/resource-policy=keep"

// An AccessReviewAudit holds the audit records of one AccessReviewCampaign, of the same name, until they are sent. It is
// written by the controller only and names people and their grants. There is nothing in it to set by hand.
type AccessReviewAudit struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec AccessReviewAuditSpec `json:"spec"`
}

// +kubebuilder:object:root=true

// AccessReviewAuditList contains a list of AccessReviewAudit.
type AccessReviewAuditList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AccessReviewAudit `json:"items"`
}

func init() {
	SchemeBuilder.Register(&AccessReviewAudit{}, &AccessReviewAuditList{})
}
