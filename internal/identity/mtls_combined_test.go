package identity

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCombinedMTLS(t *testing.T) {
	now := time.Now()
	leaf := &x509.Certificate{Raw: []byte("test leaf"), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	p := Policy{
		Devices:     []Device{{ID: "pc", Owner: "owner"}},
		Credentials: []Credential{{ID: CertificateID(leaf.Raw), DeviceID: "pc", Method: MTLS}},
		Grants:      []Grant{{DeviceID: "pc", Method: MTLS, ServiceID: "listener:test", ExpiresAt: now.Add(time.Hour)}},
	}
	for _, tc := range []struct {
		name, mode                string
		cert, web, revoked, allow bool
	}{
		{"or neither", "mtls-or-knock", false, false, false, false},
		{"or web", "mtls-or-knock", false, true, false, true},
		{"or cert", "mtls-or-knock", true, false, false, true},
		{"or revoked", "mtls-or-knock", true, true, true, false},
		{"and web", "mtls-and-knock", false, true, false, false},
		{"and cert", "mtls-and-knock", true, false, false, false},
		{"and both", "mtls-and-knock", true, true, false, true},
		{"unknown", "unknown", true, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "https://test/", nil)
			req.TLS = &tls.ConnectionState{HandshakeComplete: true}
			if tc.cert {
				req.TLS.PeerCertificates = []*x509.Certificate{leaf}
				req.TLS.VerifiedChains = [][]*x509.Certificate{{leaf}}
			}
			p.Credentials[0].Revoked = tc.revoked
			h := RequireCombinedMTLS(func() Policy { return p }, "listener:test", tc.mode, func(*http.Request) bool { return tc.web }, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if (w.Code == 200) != tc.allow {
				t.Fatalf("unexpected status %d", w.Code)
			}
		})
	}
}
