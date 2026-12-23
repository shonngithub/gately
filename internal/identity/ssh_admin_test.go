package identity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestGenerateSSHBackendKey(t *testing.T) {
	dir := t.TempDir()
	a, err := GenerateSSHBackendKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateSSHBackendKey(dir)
	if err != nil || a.File == b.File {
		t.Fatal("keys must be unique")
	}
	raw, err := os.ReadFile(filepath.Join(dir, a.File))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) != a.PublicKey {
		t.Fatal("public key mismatch")
	}
}
