package identity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"time"
)

const caStorageName = "identity-client-ca"

type storedCA struct {
	Certificate string `json:"certificate"`
	PrivateKey  string `json:"privateKey"`
}

type IssuedCertificate struct {
	ID          string    `json:"id"`
	Certificate string    `json:"certificate"`
	CA          string    `json:"ca"`
	ExpiresAt   time.Time `json:"expiresAt"`
}

func serialNumber() (*big.Int, error) {
	for {
		n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if err != nil || n.Sign() > 0 {
			return n, err
		}
	}
}

func pemBlock(raw, typ string) (*pem.Block, error) {
	if len(raw) > 128<<10 {
		return nil, errors.New("PEM too large")
	}
	b, rest := pem.Decode([]byte(raw))
	if b == nil || b.Type != typ || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid PEM")
	}
	return b, nil
}

func newClientCA(now time.Time) (storedCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return storedCA{}, err
	}
	serial, err := serialNumber()
	if err != nil {
		return storedCA{}, err
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Gately Identity Client CA"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.AddDate(5, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return storedCA{}, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return storedCA{}, err
	}
	return storedCA{
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		PrivateKey:  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
	}, nil
}

// caLocked is called only under Registry.mu; the CA key never leaves storage.
func (r *Registry) caLocked(now time.Time) (storedCA, *x509.Certificate, *ecdsa.PrivateKey, error) {
	var ca storedCA
	found, err := r.store.Load(caStorageName, &ca)
	if err != nil {
		return ca, nil, nil, err
	}
	if !found {
		ca, err = newClientCA(now)
		if err != nil {
			return ca, nil, nil, err
		}
		if err := r.store.Save(caStorageName, ca); err != nil {
			return ca, nil, nil, err
		}
	}
	cb, err := pemBlock(ca.Certificate, "CERTIFICATE")
	if err != nil {
		return ca, nil, nil, err
	}
	kb, err := pemBlock(ca.PrivateKey, "PRIVATE KEY")
	if err != nil {
		return ca, nil, nil, err
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return ca, nil, nil, err
	}
	parsed, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return ca, nil, nil, err
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || !key.PublicKey.Equal(cert.PublicKey) || !cert.IsCA ||
		cert.KeyUsage&x509.KeyUsageCertSign == 0 || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) ||
		cert.CheckSignatureFrom(cert) != nil {
		return ca, nil, nil, errors.New("invalid client CA")
	}
	return ca, cert, key, nil
}

func (r *Registry) ClientCA() (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ca, _, _, err := r.caLocked(time.Now())
	return ca.Certificate, err
}

func allowedCSRKey(key any) bool {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		return k.Curve == elliptic.P256() || k.Curve == elliptic.P384() || k.Curve == elliptic.P521()
	case ed25519.PublicKey:
		return len(k) == ed25519.PublicKeySize
	case *rsa.PublicKey:
		return k.N.BitLen() >= 2048 && k.N.BitLen() <= 8192 && k.E >= 65537
	default:
		return false
	}
}

// IssueClientCertificate verifies the CSR proof of possession, issues only
// client-auth certificates, and records the leaf fingerprint before returning
// the certificate. No requested CSR extensions, names or permissions are copied.
func (r *Registry) IssueClientCertificate(deviceID, csrPEM string, now time.Time) (IssuedCertificate, error) {
	csr, err := parseClientCSR(csrPEM)
	if err != nil {
		return IssuedCertificate{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.issueClientCertificateLocked(deviceID, csr, now)
}

func parseClientCSR(csrPEM string) (*x509.CertificateRequest, error) {
	block, err := pemBlock(csrPEM, "CERTIFICATE REQUEST")
	if err != nil {
		return nil, err
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, err
	}
	if !allowedCSRKey(csr.PublicKey) || csr.CheckSignature() != nil {
		return nil, errors.New("invalid CSR signature or key")
	}
	return csr, nil
}

// issueClientCertificateLocked persists the fingerprint before returning the leaf.
// Both manual issuance and invitation redemption use this same policy lock.
func (r *Registry) issueClientCertificateLocked(deviceID string, csr *x509.CertificateRequest, now time.Time) (IssuedCertificate, error) {
	var result IssuedCertificate
	known := false
	for _, d := range r.policy.Devices {
		if d.ID == deviceID && !d.Revoked {
			known = true
		}
	}
	if !known || deviceID == "" {
		return result, ErrDenied
	}
	ca, parent, key, err := r.caLocked(now)
	if err != nil {
		return result, err
	}
	serial, err := serialNumber()
	if err != nil {
		return result, err
	}
	expires := now.Add(90 * 24 * time.Hour)
	if parent.NotAfter.Before(expires) {
		expires = parent.NotAfter
	}
	// X.509 timestamps are encoded to seconds.
	expires = expires.Truncate(time.Second)
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: deviceID},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              expires,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, csr.PublicKey, key)
	if err != nil {
		return result, err
	}
	p := clonePolicy(r.policy)
	id := CertificateID(der)
	p.Credentials = append(p.Credentials, Credential{ID: id, DeviceID: deviceID, Method: MTLS, ExpiresAt: expires})
	if err := r.saveLocked(p); err != nil {
		return result, err
	}
	return IssuedCertificate{ID: id, Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), CA: ca.Certificate, ExpiresAt: expires}, nil
}
