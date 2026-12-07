package hush

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

func TestTokenAndPagination(t *testing.T) {
	tokens := 0
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		id, secret, _ := r.BasicAuth()
		if id != "key" || secret != "secret" || r.FormValue("grant_type") != "client_credentials" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		tokens++
		_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":300}`))
	})
	mux.HandleFunc("GET /v1/access_policies", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Query().Get("cursor") == "" {
			_, _ = w.Write([]byte(`{"items":[{"id":"apl_1","created_at":"2026-10-01T10:00:00","rotated_at":null,"tags":[{"key":"owner","value":"payments"},{"key":"pci","value":""}]}],"next_page":"c2"}`))
			return
		}
		_, _ = w.Write([]byte(`{"items":[{"id":"apl_2","created_at":"2026-10-01T10:00:00","rotated_at":"2026-10-02T11:00:00.123000"}],"next_page":null}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	policies, err := NewClient(srv.URL, "key", "secret").AccessPolicies(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(policies) != 2 || policies[0].ID != "apl_1" || policies[1].ID != "apl_2" {
		t.Fatalf("policies = %+v", policies)
	}
	wantTags := []AccessTag{{Key: "owner", Value: "payments"}, {Key: "pci"}}
	if !slices.Equal(policies[0].Tags, wantTags) || policies[1].Tags != nil {
		t.Errorf("tags = %+v, %+v", policies[0].Tags, policies[1].Tags)
	}
	if policies[0].RotatedAt != nil {
		t.Errorf("rotated_at null read as %v", policies[0].RotatedAt)
	}
	want := time.Date(2026, 10, 2, 11, 0, 0, 123000000, time.UTC)
	if !policies[1].RotatedAt.Equal(want) {
		t.Errorf("rotated_at = %v, want %v", policies[1].RotatedAt, want)
	}
	if tokens != 1 {
		t.Errorf("fetched %d tokens, want 1 reused across pages", tokens)
	}
}

func TestFindingsPaginationAndFilters(t *testing.T) {
	var bodies []findingsRequest
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/oauth/token", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":300}`))
	})
	mux.HandleFunc("POST /v1/findings/certificates", func(w http.ResponseWriter, r *http.Request) {
		var body findingsRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodies = append(bodies, body)
		if body.Page == nil {
			_, _ = w.Write([]byte(`{"items":[{"id":"a","expires_at":"2026-11-01 00:00:00.123456"}],"next_page":"p2"}`))
			return
		}
		_, _ = w.Write([]byte(`{"items":[{"id":"b","expires_at":"2026-11-02T00:00:00Z"}],"next_page":null}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	certs, err := NewClient(srv.URL, "key", "secret").ExpiringCertificates(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 2 || certs[1].ID != "b" {
		t.Fatalf("certs = %+v", certs)
	}
	if len(bodies) != 2 || *bodies[1].Page != "p2" || !bodies[0].Pagination {
		t.Fatalf("requests = %+v", bodies)
	}
	f := bodies[0].Filters
	if len(f) != 2 || f[0].Name != "issue_type" || f[0].Op != "eq" || len(f[0].Values) != 2 ||
		f[1].Name != "cert_status" || f[1].Values[0] != "active" {
		t.Errorf("filters = %+v", f)
	}
}

func TestAPIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"detail":"bad key"}`))
	}))
	defer srv.Close()

	_, err := NewClient(srv.URL, "key", "wrong").AccessPolicies(context.Background())
	if err == nil {
		t.Fatal("want an error for a refused key")
	}
}

func TestRefusedTokenIsFetchedAgain(t *testing.T) {
	tokens := 0
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/oauth/token", func(w http.ResponseWriter, _ *http.Request) {
		tokens++
		_, _ = w.Write([]byte(`{"access_token":"tok` + string(rune('0'+tokens)) + `","expires_in":300}`))
	})
	mux.HandleFunc("GET /v1/deployments", func(w http.ResponseWriter, r *http.Request) {
		// The first token is refused, as after a key rotation.
		if r.Header.Get("Authorization") == "Bearer tok1" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"items":[{"id":"dep_1","name":"prod"}]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	deployments, err := NewClient(srv.URL, "key", "secret").Deployments(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(deployments) != 1 || tokens != 2 {
		t.Errorf("deployments = %+v, tokens = %d", deployments, tokens)
	}
}

func TestIdentityKeysAreCached(t *testing.T) {
	identities := `[{"fingerprint":"id1"},{"fingerprint":"id2"}]`
	evidence := map[string]int{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/oauth/token", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":300}`))
	})
	mux.HandleFunc("POST /v1/findings/identities", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"items":` + identities + `}`))
	})
	mux.HandleFunc("POST /v1/findings/issue/evidence/identity_key", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ FP string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		evidence[body.FP]++
		_, _ = w.Write([]byte(`{"items":[{"key_id":"k-` + body.FP + `","expires_at":"2026-11-01T00:00:00"}]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := NewClient(srv.URL, "key", "secret")
	ctx := context.Background()

	for range 3 {
		if keys, err := c.ExpiringIdentityKeys(ctx); err != nil || len(keys) != 2 {
			t.Fatalf("keys = %+v, %v", keys, err)
		}
	}
	if evidence["id1"] != 1 || evidence["id2"] != 1 {
		t.Errorf("evidence calls = %v, want one per identity", evidence)
	}

	// An identity that leaves the issue list and returns is fetched again.
	identities = `[{"fingerprint":"id1"}]`
	_, _ = c.ExpiringIdentityKeys(ctx)
	identities = `[{"fingerprint":"id1"},{"fingerprint":"id2"}]`
	_, _ = c.ExpiringIdentityKeys(ctx)
	if evidence["id1"] != 1 || evidence["id2"] != 2 {
		t.Errorf("evidence calls = %v", evidence)
	}

}

func TestFailedActivity(t *testing.T) {
	var body struct {
		Filters  []filter `json:"filters"`
		PageSize int      `json:"page_size"`
		DaysBack int      `json:"days_back"`
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/oauth/token", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":300}`))
	})
	mux.HandleFunc("POST /v1/access_policies/activity", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		_, _ = w.Write([]byte(`{"total":1,"items":[{"event_time":"2026-12-05 10:00:00","type":"access_policy_creds_generated",
			"status":"fail","policy_id":"apl_1","creds_id":"apl_1","root_acr_id":"acr_1","deployment_id":"dep_1",
			"pod_name":"api-7f9c","container_id":"c1"}]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	since := time.Date(2026, 12, 5, 9, 45, 0, 0, time.UTC)
	events, err := NewClient(srv.URL, "key", "secret").FailedActivity(context.Background(), since)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].PolicyID != "apl_1" || events[0].CredentialID() != "acr_1" ||
		events[0].PodName != "api-7f9c" || events[0].ContainerID != "c1" {
		t.Fatalf("events = %+v", events)
	}
	f := body.Filters
	if body.PageSize != ActivityPageSize || body.DaysBack != 1 || len(f) != 2 || f[0].Values[0] != "fail" ||
		f[1].Name != "event_time" || f[1].Op != "gte" || f[1].Values[0] != "2026-12-05 09:45:00" {
		t.Errorf("request = %+v", body)
	}
}
