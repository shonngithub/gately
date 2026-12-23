package webservice

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/wangwanjie/gately/internal/config"
	"github.com/wangwanjie/gately/internal/identity"
)

type enrollmentTestRouter struct{ *http.ServeMux }

func (r enrollmentTestRouter) HandleFunc(pattern string, handler http.HandlerFunc) {
	r.ServeMux.HandleFunc(pattern, handler)
}

func TestEnrollmentHTTPHandlers(t *testing.T) {
	store, err := config.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	reg, err := identity.OpenRegistry(store)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := reg.Replace(identity.Policy{
		Devices: []identity.Device{{ID: "test-pc", Owner: "alice"}},
		Grants:  []identity.Grant{{DeviceID: "test-pc", Method: identity.MTLS, ServiceID: "listener:git", ExpiresAt: now.Add(time.Hour)}},
	}); err != nil {
		t.Fatal(err)
	}
	m := &Module{auth: newAuthenticator("test-secret-only")}
	m.auth.identityRegistry = reg
	admin := http.NewServeMux()
	m.registerEnrollmentRoutes(enrollmentTestRouter{admin})
	request := func(handler http.Handler, method, path, code string, data []byte, secure bool) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "http://example.test"+path, bytes.NewReader(data))
		if secure {
			req.TLS = &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS12}
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-Proto", "https")
		if code != "" {
			req.Header.Set("Authorization", "Bearer "+code)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	path := "/identity/enrollment-invites"
	if w := request(admin, http.MethodPost, path, "", []byte("{\"deviceId\":\"test-pc\"}"), false); w.Code != http.StatusForbidden {
		t.Fatalf("HTTP mint accepted: %d", w.Code)
	}
	w := request(admin, http.MethodPost, path, "", []byte("{\"deviceId\":\"test-pc\"}"), true)
	var inv identity.EnrollmentInvitation
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &inv) != nil || inv.Code == "" {
		t.Fatalf("HTTPS mint failed: %d", w.Code)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: raw}))
	payload, _ := json.Marshal(map[string]string{"csr": csr})
	handler := http.HandlerFunc(m.handleEnrollment)
	for _, tc := range []struct {
		name    string
		code    string
		secure  bool
		payload []byte
		status  int
	}{
		{"HTTP", inv.Code, false, payload, http.StatusForbidden},
		{"missing code", "", true, payload, http.StatusUnauthorized},
		{"invalid code", inv.Code + "x", true, payload, http.StatusUnauthorized},
		{"claimed device", inv.Code, true, []byte("{\"deviceId\":\"other\",\"csr\":\"x\"}"), http.StatusBadRequest},
		{"oversize", inv.Code, true, bytes.Repeat([]byte("x"), 161<<10), http.StatusBadRequest},
		{"bad CSR", inv.Code, true, []byte("{\"csr\":\"invalid\"}"), http.StatusBadRequest},
		{"valid", inv.Code, true, payload, http.StatusOK},
		{"replay", inv.Code, true, payload, http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := request(handler, http.MethodPost, enrollmentPath, tc.code, tc.payload, tc.secure)
			if w.Code != tc.status {
				t.Fatalf("status %d, want %d; %s", w.Code, tc.status, w.Body.String())
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("enrollment response cachable")
			}
		})
	}
	if len(reg.Snapshot().Credentials) != 1 {
		t.Fatal("expected exactly one enrolled credential")
	}

	next, err := reg.CreateEnrollmentInvite("test-pc", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	req, err := http.NewRequest(http.MethodPost, server.URL+enrollmentPath, bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+next.Code)
	req.Header.Set("Content-Type", "application/json")
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var result identity.IssuedCertificate
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&result) != nil || result.Certificate == "" {
		t.Fatalf("TLS enrollment failed: %d", resp.StatusCode)
	}
}
