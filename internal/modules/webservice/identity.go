package webservice

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/netip"
	"time"

	"github.com/wangwanjie/gately/internal/httpx"
	"github.com/wangwanjie/gately/internal/identity"
	"github.com/wangwanjie/gately/internal/knockgate"
	"github.com/wangwanjie/gately/internal/module"
)

func (l Listener) validateIdentityTLS() error {
	if err := l.validateIdentityWeb(); err != nil {
		return err
	}
	switch l.IdentityMode {
	case "", "mtls":
		if l.IdentityKnockRule != "" {
			return errors.New("Web knock rule requires a combined identity mode")
		}
	case "mtls-or-knock", "mtls-and-knock":
		if l.IdentityClientCA == "" || l.IdentityKnockRule == "" || l.AcceptProxyProtocol {
			return errors.New("combined identity requires client CA, Web knock rule and direct connections without PROXY protocol")
		}
	default:
		return errors.New("unknown identity mode")
	}
	if l.IdentityClientCA == "" {
		if l.IdentityMode != "" {
			return errors.New("identity mode requires a client CA")
		}
		return nil
	}
	// Dedicated TLS listener only. Do not allow alternate plaintext paths,
	// TLS termination at an upstream proxy, or an untested QUIC path.
	if !l.TLS || l.HTTP3 || l.PlainHTTP != "" || l.HTTPPort != 0 {
		return errors.New("identity mTLS requires a dedicated HTTPS listener without HTTP/3 or plaintext ports")
	}
	if l.MinTLS != "" && l.MinTLS != "1.2" && l.MinTLS != "1.3" {
		return errors.New("identity mTLS requires TLS 1.2 or newer")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(l.IdentityClientCA)) {
		return errors.New("invalid identity client CA PEM")
	}
	return nil
}

func (l *listenerRunner) configureIdentityTLS(cfg *tls.Config) error {
	if l.cfg.IdentityClientCA == "" {
		return nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(l.cfg.IdentityClientCA)) {
		return errors.New("invalid identity client CA PEM")
	}
	cfg.ClientCAs = pool
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	if l.cfg.IdentityMode == "mtls-or-knock" {
		cfg.ClientAuth = tls.VerifyClientCertIfGiven
	}
	// Require a new authenticated handshake instead of accepting resumed sessions.
	cfg.SessionTicketsDisabled = true
	return nil
}

func (l *listenerRunner) identityHandler() (http.Handler, error) {
	if l.cfg.IdentityClientCA == "" {
		return l, nil
	}
	if l.auth == nil || l.auth.identityRegistry == nil || l.cfg.Key == "" {
		return nil, errors.New("identity registry or listener key unavailable")
	}
	mode, rule := l.cfg.IdentityMode, l.cfg.IdentityKnockRule
	strict := identity.RequireMTLS(l.auth.identityRegistry.Snapshot, "listener:"+l.cfg.Key, l)
	if mode == "" || mode == "mtls" {
		return strict, nil
	}
	return identity.RequireCombinedMTLS(l.auth.identityRegistry.Snapshot, "listener:"+l.cfg.Key, mode, func(r *http.Request) bool {
		addr, err := netip.ParseAddrPort(r.RemoteAddr)
		return err == nil && knockgate.Default.AllowedWeb(addr.Addr(), rule)
	}, l), nil
}

// Routes run under the existing authenticated module router.
// Policy is managed by authorized Web service administrators; no private keys
// or passwords are accepted by this endpoint.
func (m *Module) registerIdentityRoutes(r module.Router) {
	m.registerEnrollmentRoutes(r)
	r.HandleFunc("GET /identity/policy", func(w http.ResponseWriter, req *http.Request) {
		if m.auth == nil || m.auth.identityRegistry == nil {
			http.Error(w, "Identity unavailable", http.StatusServiceUnavailable)
			return
		}
		httpx.OK(w, m.auth.identityRegistry.Snapshot())
	})
	r.HandleFunc("PUT /identity/policy", func(w http.ResponseWriter, req *http.Request) {
		if m.auth == nil || m.auth.identityRegistry == nil {
			http.Error(w, "Identity unavailable", http.StatusServiceUnavailable)
			return
		}
		var policy identity.Policy
		if err := httpx.ReadJSON(req, &policy); err != nil {
			http.Error(w, "Invalid policy", http.StatusBadRequest)
			return
		}
		if err := policy.Validate(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := m.auth.identityRegistry.Replace(policy); err != nil {
			if errors.Is(err, identity.ErrConflict) {
				httpx.Error(w, http.StatusConflict, "%v", err)
				return
			}
			http.Error(w, "Policy save failed", http.StatusInternalServerError)
			return
		}
		m.logs.Logger("").Infof("Identity policy updated")
		httpx.OK(w, m.auth.identityRegistry.Snapshot())
	})
	r.HandleFunc("POST /identity/ca", func(w http.ResponseWriter, req *http.Request) {
		if m.auth == nil || m.auth.identityRegistry == nil {
			http.Error(w, "Identity unavailable", http.StatusServiceUnavailable)
			return
		}
		cert, err := m.auth.identityRegistry.ClientCA()
		if err != nil {
			http.Error(w, "CA unavailable", http.StatusInternalServerError)
			return
		}
		httpx.OK(w, map[string]string{"certificate": cert})
	})
	r.HandleFunc("POST /identity/certificates", func(w http.ResponseWriter, req *http.Request) {
		if m.auth == nil || m.auth.identityRegistry == nil {
			http.Error(w, "Identity unavailable", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			DeviceID string `json:"deviceId"`
			CSR      string `json:"csr"`
		}
		if err := httpx.ReadJSON(req, &input); err != nil {
			http.Error(w, "Invalid CSR request", http.StatusBadRequest)
			return
		}
		result, err := m.auth.identityRegistry.IssueClientCertificate(input.DeviceID, input.CSR, time.Now())
		if err != nil {
			http.Error(w, "Certificate enrollment rejected", http.StatusBadRequest)
			return
		}
		m.logs.Logger("").Infof("Identity client certificate enrolled: %s", result.ID)
		httpx.OK(w, result)
	})
}
