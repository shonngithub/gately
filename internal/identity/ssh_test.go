package identity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func testSigner(t *testing.T) (ssh.Signer, []byte) {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func TestSSHExecAuthorizationAndHostPin(t *testing.T) {
	frontKey, _ := testSigner(t)
	otherKey, _ := testSigner(t)
	backKey, backPEM := testSigner(t)
	backHost, _ := testSigner(t)
	gatewayHost, _ := testSigner(t)
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "backend.key"), backPEM, 0600); err != nil {
		t.Fatal(err)
	}
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	const command = "git-upload-pack 'test.git'"
	serverCfg := &ssh.ServerConfig{PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if m.User() != "git" || ssh.FingerprintSHA256(k) != ssh.FingerprintSHA256(backKey.PublicKey()) {
			return nil, ErrDenied
		}
		return &ssh.Permissions{}, nil
	}}
	serverCfg.AddHostKey(backHost)
	go func() {
		for {
			raw, err := backend.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				sc, channels, requests, err := ssh.NewServerConn(c, serverCfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(requests)
				for incoming := range channels {
					if incoming.ChannelType() != "session" {
						_ = incoming.Reject(ssh.Prohibited, "session only")
						continue
					}
					ch, reqs, err := incoming.Accept()
					if err != nil {
						return
					}
					defer ch.Close()
					for req := range reqs {
						var arg struct{ Command string }
						ok := req.Type == "exec" && ssh.Unmarshal(req.Payload, &arg) == nil && arg.Command == command
						_ = req.Reply(ok, nil)
						if ok {
							_, _ = ch.Write([]byte("backend-ok"))
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
							_ = ch.CloseWrite()
							return
						}
					}
				}
			}(raw)
		}
	}()
	reg, err := OpenRegistry(&memoryStore{})
	if err != nil {
		t.Fatal(err)
	}
	id := ssh.FingerprintSHA256(frontKey.PublicKey())
	if err := reg.Replace(Policy{
		Devices:     []Device{{ID: "dev", Owner: "owner"}},
		Credentials: []Credential{{ID: id, DeviceID: "dev", Method: SSH}},
		Grants:      []Grant{{DeviceID: "dev", ServiceID: "ssh:git", Method: SSH, ExpiresAt: time.Now().Add(time.Minute)}},
	}); err != nil {
		t.Fatal(err)
	}
	cfg := SSHService{ID: "git", TargetAddress: backend.Addr().String(), BackendHostKey: string(ssh.MarshalAuthorizedKey(backHost.PublicKey())),
		Accounts: []SSHAccount{{DeviceID: "dev", LoginUser: "git", BackendUser: "git", BackendKeyFile: "backend.key", AllowedCommands: []string{command}}}}
	serve := func(pin ssh.PublicKey, key ssh.Signer, cmd string) ([]byte, error) {
		t.Helper()
		cfg.BackendHostKey = string(ssh.MarshalAuthorizedKey(pin))
		s, err := loadSSHService(cfg, root)
		if err != nil {
			t.Fatal(err)
		}
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			raw, err := l.Accept()
			if err == nil {
				s.serve(ctx, raw, reg, gatewayHost, nil)
			}
		}()
		defer func() {
			cancel()
			l.Close()
			<-done
		}()
		client, err := ssh.Dial("tcp", l.Addr().String(), &ssh.ClientConfig{User: "git",
			Auth: []ssh.AuthMethod{ssh.PublicKeys(key)}, HostKeyCallback: ssh.FixedHostKey(gatewayHost.PublicKey()), Timeout: 5 * time.Second})
		if err != nil {
			return nil, err
		}
		defer client.Close()
		session, err := client.NewSession()
		if err != nil {
			return nil, err
		}
		defer session.Close()
		return session.CombinedOutput(cmd)
	}
	out, err := serve(backHost.PublicKey(), frontKey, command)
	if err != nil || !strings.Contains(string(out), "backend-ok") {
		t.Fatalf("allowed exec: %q %v", out, err)
	}
	if _, err := serve(backHost.PublicKey(), frontKey, "id"); err == nil {
		t.Fatal("unlisted command accepted")
	}
	if _, err := serve(backHost.PublicKey(), otherKey, command); err == nil {
		t.Fatal("unregistered key accepted")
	}
	if _, err := serve(otherKey.PublicKey(), frontKey, command); err == nil {
		t.Fatal("wrong backend host key accepted")
	}
	if err := reg.RevokeDevice("dev"); err != nil {
		t.Fatal(err)
	}
	if _, err := serve(backHost.PublicKey(), frontKey, command); err == nil {
		t.Fatal("revoked device accepted")
	}
}
