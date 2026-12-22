package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// DecisionNameSeparator joins the campaign name and the grant id in a decision's name.
const DecisionNameSeparator = "-"

// An AccessReviewDecisionSpec is one reviewer's decision on one grant of one campaign.
//
// A decision is its own object, created once and never changed, so two reviewers deciding at the same moment
// write two objects and cannot overwrite each other (a merge patch of spec.decisions would). Its name is
// <campaign>-<grantID>, so a grant has at most one decision: a second create is refused as already existing.
// An admission policy shipped with the chart requires reviewedBy to be the authenticated requester, so the
// reviewer is attested by the apiserver, not claimed by the client; the object's creationTimestamp is the
// time of the decision.
type AccessReviewDecisionSpec struct {
	// Campaign: name of the AccessReviewCampaign the decision belongs to.
	// +kubebuilder:validation:MinLength=1
	Campaign string `json:"campaign"`

	// GrantID: id of the grant in the campaign snapshot.
	// +kubebuilder:validation:MinLength=1
	GrantID string `json:"grantID"`

	// Decision: Approve keeps the grant, Revoke removes it.
	// +kubebuilder:validation:Enum=Approve;Revoke
	Decision string `json:"decision"`

	// ReviewedBy: who took the decision. Admission requires it to equal the requester's username.
	// +kubebuilder:validation:MinLength=1
	ReviewedBy string `json:"reviewedBy"`

	// Comment: optional reviewer justification (kept in the evidence report). At most 256 characters.
	// +kubebuilder:validation:MaxLength=256
	// +optional
	Comment string `json:"comment,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:printcolumn:name="CAMPAIGN",type="string",JSONPath=".spec.campaign"
// +kubebuilder:printcolumn:name="GRANT",type="string",JSONPath=".spec.grantID"
// +kubebuilder:printcolumn:name="DECISION",type="string",JSONPath=".spec.decision"
// +kubebuilder:printcolumn:name="BY",type="string",JSONPath=".spec.reviewedBy"
// +kubebuilder:printcolumn:name="AGE",type="date",JSONPath=".metadata.creationTimestamp"
// +kubebuilder:resource:scope=Cluster,categories={accessreview,krateo}
// +kubebuilder:metadata:annotations="helm.sh/resource-policy=keep"

// An AccessReviewDecision records a reviewer's Approve or Revoke on one grant of a campaign. Create-only: see
// AccessReviewDecisionSpec.
type AccessReviewDecision struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec AccessReviewDecisionSpec `json:"spec"`
}

// +kubebuilder:object:root=true

// AccessReviewDecisionList contains a list of AccessReviewDecision.
type AccessReviewDecisionList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AccessReviewDecision `json:"items"`
}

func init() {
	SchemeBuilder.Register(&AccessReviewDecision{}, &AccessReviewDecisionList{})
}
