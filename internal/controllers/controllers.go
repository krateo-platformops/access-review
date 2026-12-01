package controllers

import (
	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/krateo-platformops/access-review/internal/controllers/campaign"
	"github.com/krateo-platformops/access-review/internal/controllers/common/option"
)

// Setup creates all controllers with the supplied logger and adds them to
// the supplied manager.
func Setup(mgr ctrl.Manager, o option.SetupOptions) error {
	for _, setup := range []func(ctrl.Manager, option.SetupOptions) error{
		campaign.Setup,
	} {
		if err := setup(mgr, o); err != nil {
			return err
		}
	}
	return nil
}
