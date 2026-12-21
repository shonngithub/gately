package identity

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func enrollmentRegistryForTest(t *testing.T) (*Registry, *memoryStore, time.Time) {
	t.Helper()
	store := &memoryStore{}
	r, err := OpenRegistry(store)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := r.Replace(Policy{
		Devices: []Device{{ID: "test-pc", Owner: "alice"}, {ID: "other", Owner: "bob"}, {ID: "revoked", Owner: "alice", Revoked: true}},
		Grants:  []Grant{{DeviceID: "test-pc", ServiceID: "listener:git", Method: MTLS, ExpiresAt: now.Add(time.Hour)}},
	}); err != nil {
		t.Fatal(err)
	}
	return r, store, now
}

func TestInvitationOneUseAndScope(t *testing.T) {
	r, store, now := enrollmentRegistryForTest(t)
	for _, id := range []string{"missing", "other", "revoked", "../test-pc"} {
		if _, err := r.CreateEnrollmentInvite(id, now); !errors.Is(err, ErrEnrollmentDenied) {
			t.Fatalf("unauthorized device %q accepted: %v", id, err)
		}
	}
	first, err := r.CreateEnrollmentInvite("test-pc", now)
	if err != nil {
		t.Fatal(err)
	}
	second, err := r.CreateEnrollmentInvite("test-pc", now)
	if err != nil {
		t.Fatal(err)
	}
	if first.Code == second.Code || r.CheckEnrollmentInvite(first.Code, now) || !r.CheckEnrollmentInvite(second.Code, now) {
		t.Fatal("regeneration did not replace invite")
	}
	if r.CheckEnrollmentInvite(strings.Replace(second.Code, "test-pc", "other", 1), now) {
		t.Fatal("modified device prefix accepted")
	}
	list, _ := json.Marshal(r.EnrollmentInvites(now))
	if strings.Contains(string(list), second.Code) || len(r.EnrollmentInvites(now)) != 1 {
		t.Fatal("invitation listing leaked code or was not limited")
	}
	csr, key := makeCSR(t)
	if _, err = r.RedeemEnrollmentInvite(second.Code, "bad csr", now); !errors.Is(err, ErrEnrollmentCSR) {
		t.Fatal("invalid CSR accepted", err)
	}
	issued, err := r.RedeemEnrollmentInvite(second.Code, csr, now)
	if err != nil {
		t.Fatal(err)
	}
	if r.CheckEnrollmentInvite(second.Code, now) {
		t.Fatal("used invitation still valid")
	}
	if _, err = r.RedeemEnrollmentInvite(second.Code, csr, now); !errors.Is(err, ErrEnrollmentDenied) {
		t.Fatal("replayed code accepted", err)
	}
	block, _ := pem.Decode([]byte(issued.Certificate))
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || leaf.Subject.CommonName != "test-pc" || !key.PublicKey.Equal(leaf.PublicKey) {
		t.Fatal("leaf did not bind the invited device and CSR public key", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(issued.CA)) {
		t.Fatal("missing client CA")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Snapshot().Authorize(MTLS, issued.ID, "listener:git", now); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Snapshot().Authorize(MTLS, issued.ID, "listener:other", now); !errors.Is(err, ErrDenied) {
		t.Fatal("invited credential gained another service")
	}
	reopened, err := OpenRegistry(store)
	if err != nil || len(reopened.Snapshot().Credentials) != 1 || reopened.CheckEnrollmentInvite(second.Code, now) {
		t.Fatal("credential not persisted or code survived restart", err)
	}
	for _, data := range store.data {
		if strings.Contains(string(data), second.Code) {
			t.Fatal("raw enrollment code persisted")
		}
	}
}

func TestInvitationExpiryRevocationAndPolicyChange(t *testing.T) {
	r, _, now := enrollmentRegistryForTest(t)
	create := func() EnrollmentInvitation {
		t.Helper()
		v, err := r.CreateEnrollmentInvite("test-pc", now)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	csr, _ := makeCSR(t)
	v := create()
	if _, err := r.RedeemEnrollmentInvite(v.Code, csr, now.Add(EnrollmentTTL)); !errors.Is(err, ErrEnrollmentDenied) {
		t.Fatal("expired invitation accepted", err)
	}
	v = create()
	r.RevokeEnrollmentInvite(v.ID)
	if r.CheckEnrollmentInvite(v.Code, now) {
		t.Fatal("revoked invitation valid")
	}
	v = create()
	if err := r.Replace(r.Snapshot()); err != nil {
		t.Fatal(err)
	}
	if r.CheckEnrollmentInvite(v.Code, now) {
		t.Fatal("policy replacement did not invalidate invite")
	}
	v = create()
	for range maxEnrollmentAttempts {
		if _, err := r.RedeemEnrollmentInvite(v.Code, "bad", now); !errors.Is(err, ErrEnrollmentCSR) {
			t.Fatal("unexpected attempt result", err)
		}
	}
	if _, err := r.RedeemEnrollmentInvite(v.Code, csr, now); !errors.Is(err, ErrEnrollmentDenied) {
		t.Fatal("attempt limit not enforced", err)
	}
	v = create()
	if err := r.RevokeDevice("test-pc"); err != nil {
		t.Fatal(err)
	}
	if r.CheckEnrollmentInvite(v.Code, now) {
		t.Fatal("revoked device invite accepted")
	}
}

func TestInvitationConcurrentRedemptionAndFailedSave(t *testing.T) {
	r, store, now := enrollmentRegistryForTest(t)
	csr, _ := makeCSR(t)
	v, err := r.CreateEnrollmentInvite("test-pc", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.ClientCA(); err != nil {
		t.Fatal(err)
	}
	store.fail = true
	if _, err := r.RedeemEnrollmentInvite(v.Code, csr, now); err == nil || len(r.Snapshot().Credentials) != 0 {
		t.Fatal("failed persistence granted access", err)
	}
	store.fail = false
	var wg sync.WaitGroup
	var successes atomic.Int32
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := r.RedeemEnrollmentInvite(v.Code, csr, now); err == nil {
				successes.Add(1)
			} else if !errors.Is(err, ErrEnrollmentDenied) {
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 1 || len(r.Snapshot().Credentials) != 1 {
		t.Fatalf("concurrent redemption produced %d certificates", successes.Load())
	}
}
