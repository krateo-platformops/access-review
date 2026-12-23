package campaign

import (
	"testing"
	"time"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestPollUntilDeadline(t *testing.T) {
	now := time.Date(2026, 12, 23, 11, 0, 0, 0, time.UTC)
	hook := pollUntilDeadline(func() time.Time { return now })
	poll := 2 * time.Minute
	at := func(d time.Duration) *campaignv1alpha1.AccessReviewCampaign {
		tm := metav1.NewTime(now.Add(d))
		return &campaignv1alpha1.AccessReviewCampaign{Spec: campaignv1alpha1.AccessReviewCampaignSpec{Deadline: &tm}}
	}
	cases := []struct {
		name string
		cr   *campaignv1alpha1.AccessReviewCampaign
		want time.Duration
	}{
		{"no deadline", &campaignv1alpha1.AccessReviewCampaign{}, poll},
		{"deadline shorter than the interval: one second after it", at(45 * time.Second), 46 * time.Second},
		{"deadline half a second away", at(500 * time.Millisecond), 1500 * time.Millisecond},
		{"deadline exactly the interval away", at(poll), poll},
		{"deadline further than the interval", at(10 * time.Minute), poll},
		{"deadline just passed", at(-time.Second), poll},
		{"deadline long passed", at(-time.Hour), poll},
		{"deadline this very instant", at(0), poll},
	}
	for _, c := range cases {
		got := hook(c.cr, poll)
		if got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		if got <= 0 {
			t.Errorf("%s: %v is not positive", c.name, got)
		}
	}
}
