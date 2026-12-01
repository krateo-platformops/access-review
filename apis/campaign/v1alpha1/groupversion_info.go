// Package v1alpha1 contains API Schema definitions for the accessreview v1alpha1 API group
// +kubebuilder:object:generate=true
// +groupName=accessreview.krateo.io
// +versionName=v1alpha1
package v1alpha1

import (
	"reflect"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/scheme"
)

// Package type metadata.
const (
	Group   = "accessreview.krateo.io"
	Version = "v1alpha1"
)

var (
	// SchemeGroupVersion is group version used to register these objects
	SchemeGroupVersion = schema.GroupVersion{Group: Group, Version: Version}

	// SchemeBuilder is used to add go types to the GroupVersionKind scheme
	SchemeBuilder = &scheme.Builder{GroupVersion: SchemeGroupVersion}
)

var (
	AccessReviewCampaignKind             = reflect.TypeOf(AccessReviewCampaign{}).Name()
	AccessReviewCampaignGroupKind        = schema.GroupKind{Group: Group, Kind: AccessReviewCampaignKind}.String()
	AccessReviewCampaignKindAPIVersion   = AccessReviewCampaignKind + "." + SchemeGroupVersion.String()
	AccessReviewCampaignGroupVersionKind = SchemeGroupVersion.WithKind(AccessReviewCampaignKind)
)

func init() {
	SchemeBuilder.Register(&AccessReviewCampaign{}, &AccessReviewCampaignList{})
}
