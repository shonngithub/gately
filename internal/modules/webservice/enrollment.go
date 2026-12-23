package webservice

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/wangwanjie/gately/internal/httpx"
	"github.com/wangwanjie/gately/internal/identity"
	"github.com/wangwanjie/gately/internal/module"
)

const enrollmentPath = "/api/webservice/public/identity/enroll"

// Bound concurrent authorized request body reads and signing attempts.
// Invalid invitations are rejected before reading the CSR.
var enrollmentSlots = make(chan struct{}, 8)

func (m *Module) enrollmentRegistry() *identity.Registry {
	if m.auth == nil {
		return nil
	}
	return m.auth.identityRegistry
}

// In this preview, enrollment requires TLS terminated directly at Gately.
// Do not trust a client-supplied X-Forwarded-Proto header.
func enrollmentHTTPS(r *http.Request) bool {
	return r.TLS != nil && r.TLS.HandshakeComplete && r.TLS.Version >= tls.VersionTLS12
}

func enrollmentCode(r *http.Request) string {
	values := r.Header.Values("Authorization")
	if len(values) != 1 || len(values[0]) > 128 {
		return ""
	}
	scheme, code, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return code
}

func (m *Module) registerEnrollmentRoutes(r module.Router) {
	r.HandleFunc("GET /identity/enrollment-invites", func(w http.ResponseWriter, req *http.Request) {
		reg := m.enrollmentRegistry()
		if reg == nil {
			httpx.Error(w, http.StatusServiceUnavailable, "Identity unavailable")
			return
		}
		httpx.OK(w, reg.EnrollmentInvites(time.Now()))
	})
	r.HandleFunc("POST /identity/enrollment-invites", func(w http.ResponseWriter, req *http.Request) {
		if !enrollmentHTTPS(req) {
			httpx.Error(w, http.StatusForbidden, "Enrollment requires direct HTTPS at Gately")
			return
		}
		reg := m.enrollmentRegistry()
		if reg == nil {
			httpx.Error(w, http.StatusServiceUnavailable, "Identity unavailable")
			return
		}
		var input struct {
			DeviceID string `json:"deviceId"`
		}
		req.Body = http.MaxBytesReader(w, req.Body, 4096)
		if err := httpx.ReadJSON(req, &input); err != nil {
			httpx.Error(w, http.StatusBadRequest, "Invalid enrollment request")
			return
		}
		invite, err := reg.CreateEnrollmentInvite(input.DeviceID, time.Now())
		if err != nil {
			switch {
			case errors.Is(err, identity.ErrEnrollmentDenied):
				httpx.Error(w, http.StatusBadRequest, "Save an active device with a valid mTLS listener grant first; device ID must use letters, digits, dot, hyphen or underscore")
			case errors.Is(err, identity.ErrEnrollmentLimit):
				httpx.Error(w, http.StatusTooManyRequests, "Too many outstanding invitations")
			default:
				httpx.Error(w, http.StatusInternalServerError, "Invitation creation failed")
			}
			return
		}
		httpx.OK(w, invite)
	})
	r.HandleFunc("DELETE /identity/enrollment-invites/{id}", func(w http.ResponseWriter, req *http.Request) {
		reg := m.enrollmentRegistry()
		if reg == nil {
			httpx.Error(w, http.StatusServiceUnavailable, "Identity unavailable")
			return
		}
		reg.RevokeEnrollmentInvite(req.PathValue("id"))
		httpx.OK(w, map[string]bool{"ok": true})
	})
}

// PublicRoutes implements module.PublicRouter. This handler intentionally
// does not accept an administrator cookie, device ID, grant or private key.
func (m *Module) PublicRoutes(r module.Router) {
	r.HandleFunc("POST /identity/enroll", m.handleEnrollment)
}

// PublicAuth only bypasses the framework security entry for the exact
// enrollment route and a valid, pending invitation over direct TLS.
func (m *Module) PublicAuth(r *http.Request) bool {
	reg := m.enrollmentRegistry()
	return reg != nil && r.Method == http.MethodPost && r.URL.Path == enrollmentPath &&
		r.URL.RawQuery == "" && enrollmentHTTPS(r) &&
		reg.CheckEnrollmentInvite(enrollmentCode(r), time.Now())
}

func (m *Module) handleEnrollment(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !enrollmentHTTPS(req) {
		httpx.Error(w, http.StatusForbidden, "Enrollment requires direct HTTPS at Gately")
		return
	}
	if !m.PublicAuth(req) {
		httpx.Error(w, http.StatusUnauthorized, "Invalid or expired enrollment invitation")
		return
	}
	select {
	case enrollmentSlots <- struct{}{}:
		defer func() { <-enrollmentSlots }()
	default:
		httpx.Error(w, http.StatusTooManyRequests, "Enrollment busy; retry later")
		return
	}
	// Explicitly reject additional JSON fields and additional JSON values.
	// CSR PEM is limited again by the registry before parsing.
	if !strings.HasPrefix(strings.ToLower(req.Header.Get("Content-Type")), "application/json") {
		httpx.Error(w, http.StatusBadRequest, "Expected JSON")
		return
	}
	req.Body = http.MaxBytesReader(w, req.Body, 160<<10)
	dec := json.NewDecoder(req.Body)
	dec.DisallowUnknownFields()
	var input struct {
		CSR string `json:"csr"`
	}
	if err := dec.Decode(&input); err != nil || dec.Decode(new(any)) != io.EOF {
		httpx.Error(w, http.StatusBadRequest, "Invalid enrollment request")
		return
	}
	reg := m.enrollmentRegistry()
	result, err := reg.RedeemEnrollmentInvite(enrollmentCode(req), input.CSR, time.Now())
	if err != nil {
		switch {
		case errors.Is(err, identity.ErrEnrollmentDenied):
			httpx.Error(w, http.StatusUnauthorized, "Invalid or expired enrollment invitation")
		case errors.Is(err, identity.ErrEnrollmentCSR):
			httpx.Error(w, http.StatusBadRequest, "Invalid CSR")
		default:
			httpx.Error(w, http.StatusInternalServerError, "Enrollment failed")
		}
		return
	}
	// Log the public certificate fingerprint only, never the invite or CSR.
	if m.logs != nil {
		m.logs.Logger("").Infof("Identity client certificate enrolled by invitation: %s", result.ID)
	}
	httpx.OK(w, result)
}
