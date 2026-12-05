package exporter

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/hushsecurity/hush-exporter/internal/hush"
)

type fakeAPI struct {
	calls           map[string]int
	certErr         error
	certDeployments []string
	activity        []hush.ActivityEvent
	activityErr     error
	activitySince   time.Time
}

func (f *fakeAPI) call(name string) { f.calls[name]++ }

func (f *fakeAPI) ExpiringCertificates(context.Context) ([]hush.Certificate, error) {
	f.call("certificates")
	if f.certErr != nil {
		return nil, f.certErr
	}
	return []hush.Certificate{{ID: "c1", DeploymentIDs: f.certDeployments}}, nil
}

func (f *fakeAPI) ExpiringIdentityKeys(context.Context) ([]hush.ExpiringIdentityKey, error) {
	f.call("identity_keys")
	return nil, nil
}

func (f *fakeAPI) AccessPolicies(context.Context) ([]hush.AccessPolicy, error) {
	f.call("policies")
	return nil, nil
}

func (f *fakeAPI) AccessCredentials(context.Context) ([]hush.AccessCredential, error) {
	return nil, nil
}

func (f *fakeAPI) SecretStores(context.Context) ([]hush.SecretStore, error) { return nil, nil }

func (f *fakeAPI) SecretStoreStatuses(context.Context, string) ([]hush.SecretStoreStatus, error) {
	return nil, nil
}

func (f *fakeAPI) Deployments(context.Context) ([]hush.Deployment, error) {
	f.call("deployments")
	return []hush.Deployment{{ID: "dep_1", Name: "prod"}}, nil
}

func (f *fakeAPI) FailedActivity(_ context.Context, since time.Time) ([]hush.ActivityEvent, error) {
	f.activitySince = since
	return f.activity, f.activityErr
}

func TestUnknownSource(t *testing.T) {
	if _, err := NewPoller(&fakeAPI{}, []string{"certificates", "nope"}); err == nil {
		t.Error("unknown source accepted")
	}
}

func TestOnlyEnabledSourcesArePolled(t *testing.T) {
	api := &fakeAPI{calls: map[string]int{}}
	p, err := NewPoller(api, []string{sourceCertificates})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	p.pollFindings(ctx)
	p.pollStatus(ctx)
	if api.calls["certificates"] != 1 || api.calls["identity_keys"] != 0 || api.calls["policies"] != 0 {
		t.Errorf("calls = %v", api.calls)
	}
}

func TestFailedPollKeepsData(t *testing.T) {
	api := &fakeAPI{calls: map[string]int{}}
	p, _ := NewPoller(api, nil)
	ctx := context.Background()
	p.pollFindings(ctx)
	api.certErr = errors.New("down")
	p.pollFindings(ctx)

	s := p.snapshot()
	if len(s.certificates) != 1 {
		t.Errorf("certificates = %+v, want the last good read", s.certificates)
	}
	if state := s.polls[sourceCertificates]; state.up || state.lastSuccess.IsZero() {
		t.Errorf("state = %+v, want down with a last success", state)
	}
}

func TestDeploymentNamesAreCached(t *testing.T) {
	api := &fakeAPI{calls: map[string]int{}, certDeployments: []string{"dep_1"}}
	p, _ := NewPoller(api, nil)
	ctx := context.Background()
	for range 3 {
		p.refreshDeployments(ctx)
		p.pollFindings(ctx)
	}
	if api.calls["deployments"] != 1 {
		t.Errorf("deployment fetches = %d, want 1", api.calls["deployments"])
	}

	// An id it does not know refetches.
	api.certDeployments = []string{"dep_new"}
	p.pollFindings(ctx)
	p.refreshDeployments(ctx)
	if api.calls["deployments"] != 2 {
		t.Errorf("deployment fetches = %d, want 2", api.calls["deployments"])
	}
}

func TestFailuresAreCountedOnce(t *testing.T) {
	ev := func(pod string) hush.ActivityEvent {
		return hush.ActivityEvent{EventTime: hush.Time{Time: time.Now().UTC().Truncate(time.Second)},
			Type: "access_policy_creds_generated", PolicyID: "apl_1", DeploymentID: "dep_1", PodName: pod}
	}
	old, a, b := ev("p0"), ev("p1"), ev("p2")
	api := &fakeAPI{calls: map[string]int{}, activity: []hush.ActivityEvent{old}}
	p, _ := NewPoller(api, nil)
	ctx := context.Background()

	p.pollActivity(ctx) // only marks what is there
	for _, page := range [][]hush.ActivityEvent{{a, b, old}, {}, {a, b, old}} {
		api.activity = page
		p.pollActivity(ctx)
	}
	api.activityErr = errors.New("down")
	p.pollActivity(ctx)

	s := p.snapshot()
	key := failureKey{PolicyID: "apl_1", Type: "access_policy_creds_generated", DeploymentID: "dep_1"}
	if len(s.failures) != 1 || s.failures[key] != 2 {
		t.Errorf("failures = %v, want 2 for %v", s.failures, key)
	}
	if s.polls[sourceAccessActivity].up {
		t.Error("activity source up after a failed poll")
	}
}

func TestActivityReadsFromLastGoodRead(t *testing.T) {
	api := &fakeAPI{calls: map[string]int{}}
	p, _ := NewPoller(api, nil)
	ctx := context.Background()
	p.pollActivity(ctx)
	read := p.activityRead

	api.activityErr = errors.New("down")
	p.pollActivity(ctx)
	api.activityErr = nil
	p.pollActivity(ctx)
	if want := read.Add(-activityOverlap).Truncate(time.Second); !api.activitySince.Equal(want) {
		t.Errorf("since = %v, want %v", api.activitySince, want)
	}
}
