package authclient

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// 24 December 2026: auth-api returns an App's type as its service, so a tenant's own App key was a
// service caller like any internal one, and services that let services through gave The Nook's
// site key their trust. A tenant App is now marked, and a middleware that names its service needs
// a scope for it.
func TestTenantAppKey(t *testing.T) {
	auth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Header.Get("X-API-Key") {
		case "nook-messages":
			_, _ = w.Write([]byte(`{"client_id":"c1","tenant_id":"t-urban","roles":["service"],"service":"tenant","scopes":["notifications:read","notifications:write"]}`))
		case "nook-all":
			_, _ = w.Write([]byte(`{"client_id":"c2","tenant_id":"t-urban","roles":["service"],"service":"tenant","scopes":["*"]}`))
		case "platform":
			_, _ = w.Write([]byte(`{"client_id":"c3","tenant_id":"t-cv","roles":["superuser","service"],"service":"platform","scopes":[]}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer auth.Close()

	var seen *Claims
	guard := func(service string) http.Handler {
		m := NewAuthMiddlewareWithAPIKey(nil, NewAPIKeyValidator(auth.URL, auth.Client()))
		if service != "" {
			m = m.WithService(service)
		}
		return m.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen, _ = ClaimsFromContext(r.Context())
		}))
	}
	call := func(h http.Handler, key string) int {
		seen = nil
		r := httptest.NewRequest(http.MethodGet, "/x", nil)
		r.Header.Set("X-API-Key", key)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Code
	}

	notifications, inventory, open := guard("notifications"), guard("inventory"), guard("")
	if code := call(notifications, "nook-messages"); code != http.StatusOK || seen == nil {
		t.Fatalf("scoped key on its service: %d", code)
	}
	if !seen.IsService || !seen.IsTenantApp || seen.TrustedService() || seen.ActsForAnyTenant() {
		t.Fatalf("tenant App claims: %+v", seen)
	}
	if code := call(inventory, "nook-messages"); code != http.StatusForbidden || seen != nil {
		t.Fatalf("key without a scope for inventory: %d", code)
	}
	if code := call(inventory, "nook-all"); code != http.StatusOK {
		t.Fatalf("a * scope covers every service: %d", code)
	}
	if code := call(open, "nook-messages"); code != http.StatusOK {
		t.Fatalf("a middleware without a service keeps today's behaviour: %d", code)
	}
	if code := call(inventory, "platform"); code != http.StatusOK || seen == nil {
		t.Fatalf("platform key: %d", code)
	}
	if seen.IsTenantApp || !seen.TrustedService() || !seen.ActsForAnyTenant() {
		t.Fatalf("platform App claims: %+v", seen)
	}
}

func TestScopeCovers(t *testing.T) {
	for _, c := range []struct {
		scopes []string
		want   bool
	}{
		{[]string{"notifications:write"}, true},
		{[]string{"notifications"}, true},
		{[]string{"*"}, true},
		{[]string{"treasury:*"}, false},
		{[]string{"notificationsx:write"}, false},
		{nil, false},
	} {
		if got := ScopeCovers(c.scopes, "notifications"); got != c.want {
			t.Errorf("ScopeCovers(%v) = %v, want %v", c.scopes, got, c.want)
		}
	}
}

func TestClaimsTrustHelpersNil(t *testing.T) {
	var c *Claims
	if c.TrustedService() || c.ActsForAnyTenant() {
		t.Fatal("nil claims are trusted with nothing")
	}
	if (&Claims{IsService: true}).TrustedService() != true {
		t.Fatal("an internal service account (no App type) stays trusted")
	}
}
