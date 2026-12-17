package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

type memoryStore struct {
	mu   sync.Mutex
	data map[string][]byte
	fail bool
}

func (s *memoryStore) Load(name string, v any) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.data[name]
	if !ok {
		return false, nil
	}
	return true, json.Unmarshal(b, v)
}

func (s *memoryStore) Save(name string, v any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return errors.New("injected storage failure")
	}
	b, err := json.Marshal(v)
	if err == nil {
		if s.data == nil {
			s.data = map[string][]byte{}
		}
		s.data[name] = b
	}
	return err
}

func TestRegistryPersistenceAndConflict(t *testing.T) {
	store := &memoryStore{}
	r, err := OpenRegistry(store)
	if err != nil {
		t.Fatal(err)
	}
	p := Policy{Devices: []Device{{ID: "pc", Owner: "owner"}}}
	if err := r.Replace(p); err != nil {
		t.Fatal(err)
	}
	stale := r.Snapshot()
	copy := r.Snapshot()
	copy.Devices[0].Owner = "changed"
	if r.Snapshot().Devices[0].Owner != "owner" {
		t.Fatal("snapshot aliases registry")
	}
	if err := r.RevokeDevice("pc"); err != nil {
		t.Fatal(err)
	}
	if err := r.Replace(stale); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale write accepted: %v", err)
	}
	reopened, err := OpenRegistry(store)
	if err != nil || !reopened.Snapshot().Devices[0].Revoked {
		t.Fatalf("revocation not persisted: %v", err)
	}
	store.fail = true
	next := r.Snapshot()
	next.Devices[0].Revoked = false
	if err := r.Replace(next); err == nil || !r.Snapshot().Devices[0].Revoked {
		t.Fatal("failed write changed live policy")
	}
}

func makeCSR(t *testing.T) (string, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: raw})), key
}

func TestMTLSHandshakeAndRevocation(t *testing.T) {
	r, err := OpenRegistry(&memoryStore{})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	p := Policy{
		Devices: []Device{{ID: "pc", Owner: "a"}, {ID: "other", Owner: "b"}},
		Grants:  []Grant{{DeviceID: "pc", Method: MTLS, ServiceID: "listener:git", ExpiresAt: now.Add(time.Hour)}},
	}
	if err := r.Replace(p); err != nil {
		t.Fatal(err)
	}
	issue := func(device string) (tls.Certificate, string) {
		csr, key := makeCSR(t)
		result, err := r.IssueClientCertificate(device, csr, now)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode([]byte(result.Certificate))
		return tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: key}, result.CA
	}
	allowed, ca := issue("pc")
	denied, _ := issue("other")
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(ca)) {
		t.Fatal("CA could not be loaded")
	}
	server := httptest.NewUnstartedServer(RequireMTLS(r.Snapshot, "listener:git", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()
	clientFor := func(cert tls.Certificate) *http.Client {
		tr := server.Client().Transport.(*http.Transport).Clone()
		tr.TLSClientConfig.Certificates = []tls.Certificate{cert}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, Timeout: 5 * time.Second}
	}
	status := func(c *http.Client, expected int) {
		t.Helper()
		resp, err := c.Get(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != expected {
			t.Fatalf("status %d, expected %d", resp.StatusCode, expected)
		}
	}
	client := clientFor(allowed)
	status(client, http.StatusOK)
	status(clientFor(denied), http.StatusForbidden)
	resp, err := server.Client().Get(server.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatal("missing certificate accepted")
	}
	if err := r.RevokeDevice("pc"); err != nil {
		t.Fatal(err)
	}
	status(client, http.StatusForbidden)
	if _, err := r.IssueClientCertificate("pc", "invalid", now); err == nil {
		t.Fatal("invalid CSR accepted")
	}
}
