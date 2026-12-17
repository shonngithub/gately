package webservice

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/wangwanjie/gately/internal/config"
	"github.com/wangwanjie/gately/internal/identity"
	"github.com/wangwanjie/gately/internal/webauthn"
)

func TestIdentityPasskeyRejectsLegacyCookieAndRevocation(t *testing.T) {
	store, err := config.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	reg, err := identity.OpenRegistry(store)
	if err != nil {
		t.Fatal(err)
	}
	a := newAuthenticator("test-secret-only")
	a.identityRegistry = reg
	a.passkeyOn.Store(true)
	u := AuthUser{ID: "user-id", Name: "alice", Password: "test", Passkeys: []webauthn.Credential{{ID: "key-id"}}}
	a.shared.set([]AuthUser{u}, nil)
	s := Site{Key: "site", scope: "listener/site", Domains: []string{"example.test"}, WebAuth: true, SharedUsers: true, IdentityPasskey: true}
	if err := reg.Replace(identity.Policy{
		Devices:     []identity.Device{{ID: "pc", Owner: u.ID}},
		Credentials: []identity.Credential{{ID: "key-id", DeviceID: "pc", Method: identity.WebAuthn}},
		Grants:      []identity.Grant{{DeviceID: "pc", ServiceID: "site:listener/site", Method: identity.WebAuthn, ExpiresAt: time.Now().Add(time.Hour)}},
	}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	req.TLS = &tls.ConnectionState{HandshakeComplete: true}
	legacy := httptest.NewRecorder()
	a.issueSharedSession(legacy, req, s, u)
	legacyReq := req.Clone(req.Context())
	for _, c := range legacy.Result().Cookies() {
		legacyReq.AddCookie(c)
	}
	if a.validIdentityPasskey(legacyReq, s) {
		t.Fatal("legacy password session bypassed passkey gate")
	}
	w := httptest.NewRecorder()
	if !a.issueIdentityPasskey(w, req, s, u, u.Passkeys[0]) {
		t.Fatal("enrolled passkey not accepted")
	}
	authed := req.Clone(req.Context())
	for _, c := range w.Result().Cookies() {
		authed.AddCookie(c)
	}
	if !a.validIdentityPasskey(authed, s) || a.validIdentityPasskey(req, s) {
		t.Fatal("session was not isolated from other requests at the same IP")
	}
	if err := reg.RevokeCredential(identity.WebAuthn, "key-id"); err != nil {
		t.Fatal(err)
	}
	if a.validIdentityPasskey(authed, s) {
		t.Fatal("revoked passkey session still valid")
	}
}

func TestIdentityPasskeyOrigin(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "https://example.test:18860/", nil)
	r.Header.Set("Origin", "https://example.test:18860")
	if !strictPasskeyOrigin(r) {
		t.Fatal("same origin denied")
	}
	for _, origin := range []string{"https://example.test:18855", "http://example.test:18860", "https://other.test", "https://example.test:18860/path"} {
		r.Header.Set("Origin", origin)
		if strictPasskeyOrigin(r) {
			t.Fatalf("wrong origin accepted: %s", origin)
		}
	}
}
