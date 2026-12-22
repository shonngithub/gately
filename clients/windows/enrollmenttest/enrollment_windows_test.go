// This Windows-only integration test uses a temporary loopback HTTPS server
// and a randomly generated test CA. It never modifies a production gateway.
package enrollmenttest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wangwanjie/gately/internal/config"
	"github.com/wangwanjie/gately/internal/identity"
)

func testServerTLS(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Gately temporary HTTPS test CA"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}, caDER
}

func TestWindowsAutoEnrollment(t *testing.T) {
	// The local Windows PowerShell client must validate the HTTPS server in CI.
	// Add ONLY a freshly generated test CA to the ephemeral GitHub runner's
	// machine Root store, avoiding interactive user trust prompts. Remove
	// it after the test. This is not part of the client script.
	serverCert, caDER := testServerTLS(t)
	caFile := filepath.Join(t.TempDir(), "test-ca.cer")
	if err := os.WriteFile(caFile, caDER, 0600); err != nil {
		t.Fatal(err)
	}
	thumb := sha1.Sum(caDER) // Windows certificate store thumbprint identifier.
	thumbprint := strings.ToUpper(hex.EncodeToString(thumb[:]))
	t.Log("installing ephemeral TLS test CA")
	addCtx, addCancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer addCancel()
	if out, err := exec.CommandContext(addCtx, "certutil.exe", "-f", "-addstore", "Root", caFile).CombinedOutput(); err != nil {
		t.Fatalf("install temporary test CA: %v: %s", err, out)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(ctx, "certutil.exe", "-delstore", "Root", thumbprint).CombinedOutput(); err != nil {
			t.Errorf("remove temporary test CA: %v: %s", err, out)
		}
	})

	store, err := config.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	reg, err := identity.OpenRegistry(store)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	device := "gately-auto-" + now.Format("20060102150405.000000000")
	if err := reg.Replace(identity.Policy{
		Devices: []identity.Device{{ID: device, Owner: "test"}},
		Grants:  []identity.Grant{{DeviceID: device, Method: identity.MTLS, ServiceID: "listener:test", ExpiresAt: now.Add(time.Hour)}},
	}); err != nil {
		t.Fatal(err)
	}
	inv, err := reg.CreateEnrollmentInvite(device, now)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.TLS == nil || r.Method != http.MethodPost || r.URL.Path != "/api/webservice/public/identity/enroll" ||
			r.Header.Get("Authorization") != "Bearer "+inv.Code {
			http.Error(w, "bad request", http.StatusForbidden)
			return
		}
		var input struct {
			CSR string `json:"csr"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 160<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&input); err != nil {
			t.Errorf("decode enrollment request: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		result, err := reg.RedeemEnrollmentInvite(inv.Code, input.CSR, time.Now())
		if err != nil {
			t.Errorf("redeem native CSR: %v", err)
			http.Error(w, "enrollment rejected", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(result)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()

	script, err := filepath.Abs(filepath.Join("..", "register-device.ps1"))
	if err != nil {
		t.Fatal(err)
	}
	run := func(origin string, explicitMode bool) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		mode := ""
		if explicitMode {
			mode = " -Mode Auto"
		}
		cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
			"$ErrorActionPreference='Stop'; & $env:GATELY_TEST_SCRIPT"+mode+" -ServerUrl $env:GATELY_TEST_URL -EnrollmentCode (ConvertTo-SecureString $env:GATELY_TEST_CODE -AsPlainText -Force)")
		cmd.Env = append(os.Environ(), "GATELY_TEST_SCRIPT="+script, "GATELY_TEST_URL="+origin, "GATELY_TEST_CODE="+inv.Code)
		return cmd.CombinedOutput()
	}
	if out, err := run(strings.Replace(srv.URL, "https:", "http:", 1), false); err == nil || calls.Load() != 0 {
		t.Fatalf("insecure enrollment accepted: %s", out)
	}
	t.Log("running Auto registration against verified HTTPS")
	if out, err := run(srv.URL, false); err != nil {
		t.Fatalf("native automatic enrollment: %v: %s", err, out)
	} else {
		t.Logf("automatic installation: %s", out)
	}
	if len(reg.Snapshot().Credentials) != 1 || reg.CheckEnrollmentInvite(inv.Code, time.Now()) || calls.Load() != 1 {
		t.Fatal("invitation was not consumed exactly once")
	}
	// Verify the certificate is in the user store with a non-exportable CNG key.
	verifyCtx, verifyCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer verifyCancel()
	verify := exec.CommandContext(verifyCtx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"$ErrorActionPreference='Stop'; $certs=@(Get-ChildItem Cert:\\CurrentUser\\My | Where-Object { $_.Subject -eq ('CN='+$env:GATELY_TEST_DEVICE) -and $_.HasPrivateKey }); if ($certs.Count -ne 1) { throw 'Missing device certificate' }; $rsa=[System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($certs[0]); if ($rsa -isnot [System.Security.Cryptography.RSACng] -or $rsa.Key.ExportPolicy -ne [System.Security.Cryptography.CngExportPolicies]::None) { throw 'Expected non-exportable CNG key' }; $rsa.Dispose();")
	verify.Env = append(os.Environ(), "GATELY_TEST_DEVICE="+device)
	if out, err := verify.CombinedOutput(); err != nil {
		t.Fatalf("verify installed key: %v: %s", err, out)
	}
	if out, err := run(srv.URL, true); err != nil || calls.Load() != 1 {
		t.Fatalf("repeat automatic enrollment redeemed again: %v: %s", err, out)
	}
}
