package identity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
)

type SSHBackendKey struct {
	File      string `json:"file"`
	PublicKey string `json:"publicKey"`
}

// GenerateSSHBackendKey creates an independent backend key without exporting
// its private half or overwriting any existing file.
func GenerateSSHBackendKey(keyRoot string) (SSHBackendKey, error) {
	if err := os.MkdirAll(keyRoot, 0700); err != nil {
		return SSHBackendKey{}, err
	}
	root, err := os.OpenRoot(keyRoot)
	if err != nil {
		return SSHBackendKey{}, err
	}
	defer root.Close()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return SSHBackendKey{}, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return SSHBackendKey{}, err
	}
	pub, err := ssh.NewPublicKey(public)
	if err != nil {
		return SSHBackendKey{}, err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return SSHBackendKey{}, err
	}
	name := "backend-" + hex.EncodeToString(nonce[:]) + ".key"
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return SSHBackendKey{}, err
	}
	err = pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		_ = root.Remove(name)
		if err != nil {
			return SSHBackendKey{}, err
		}
		return SSHBackendKey{}, closeErr
	}
	return SSHBackendKey{File: name, PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))}, nil
}

type SSHBackendProbe struct {
	TargetAddress  string `json:"targetAddress"`
	BackendHostKey string `json:"backendHostKey"`
	BackendUser    string `json:"backendUser"`
	BackendKeyFile string `json:"backendKeyFile"`
}

// ProbeSSHBackend authenticates using a pinned host key and configured private
// key. It does not open a session or execute commands.
func ProbeSSHBackend(ctx context.Context, keyRoot string, p SSHBackendProbe) error {
	a := SSHAccount{DeviceID: "probe", LoginUser: "probe", BackendUser: p.BackendUser, BackendKeyFile: p.BackendKeyFile, AllowedCommands: []string{"probe"}}
	s := SSHService{ID: "probe", ListenAddress: "127.0.0.1:1", TargetAddress: p.TargetAddress, BackendHostKey: p.BackendHostKey, MaxConnections: 1, Accounts: []SSHAccount{a}}
	cfg := SSHConfig{Services: []SSHService{s}}
	if err := cfg.Validate(); err != nil {
		return err
	}
	service, err := loadSSHService(s, keyRoot)
	if err != nil {
		return err
	}
	_, cleanup, err := service.dial(ctx, service.accounts[[2]string{"probe", "probe"}])
	if err != nil {
		return err
	}
	cleanup()
	return nil
}
