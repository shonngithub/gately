package identity

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net/http"
	"time"
)

// CertificateID identifies an exact enrolled leaf certificate, not a name
// or an untrusted HTTP header. Renewal requires enrollment of the new leaf.
func CertificateID(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// AuthorizeTLS requires a chain verified by the server's TLS configuration.
// The listener must require and verify client certificates using a dedicated
// client CA. Call again on each HTTP request to enforce policy revocation
// on reused TLS connections. TLS termination must occur at this gateway.
func (p Policy) AuthorizeTLS(state *tls.ConnectionState, service string, now time.Time) (Principal, error) {
	if state == nil || !state.HandshakeComplete || len(state.PeerCertificates) == 0 ||
		len(state.VerifiedChains) == 0 {
		return Principal{}, ErrDenied
	}
	leaf := state.PeerCertificates[0]
	if leaf == nil || len(leaf.Raw) == 0 || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return Principal{}, ErrDenied
	}
	return p.Authorize(MTLS, CertificateID(leaf.Raw), service, now)
}

// RequireMTLS obtains a fresh policy snapshot for each request.
// It is intentionally independent of any IP allowlist or proxy headers.
func RequireMTLS(snapshot func() Policy, service string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if snapshot == nil || next == nil {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		if _, err := snapshot().AuthorizeTLS(r.TLS, service, time.Now()); err != nil {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireCombinedMTLS evaluates both the current policy and the current Web
// grant for every request. An explicitly presented but unauthorized certificate
// never falls back to an IP grant.
func RequireCombinedMTLS(snapshot func() Policy, service, mode string, webAllowed func(*http.Request) bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if snapshot != nil && webAllowed != nil && next != nil && r.TLS != nil && r.TLS.HandshakeComplete {
			if len(r.TLS.PeerCertificates) == 0 {
				if mode == "mtls-or-knock" && webAllowed(r) {
					next.ServeHTTP(w, r)
					return
				}
			} else if _, err := snapshot().AuthorizeTLS(r.TLS, service, time.Now()); err == nil {
				if mode == "mtls-or-knock" || (mode == "mtls-and-knock" && webAllowed(r)) {
					next.ServeHTTP(w, r)
					return
				}
			}
		}
		http.Error(w, "Forbidden", http.StatusForbidden)
	})
}
