package identity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const SSHConfigName = "identity-ssh"
const sshHostStorage = "identity-ssh-hostkey"

type SSHConfig struct {
	Services []SSHService `json:"services"`
}

type SSHService struct {
	ID             string       `json:"id"`
	ListenAddress  string       `json:"listenAddress"`
	TargetAddress  string       `json:"targetAddress"`
	BackendHostKey string       `json:"backendHostKey"`
	MaxConnections int          `json:"maxConnections"`
	Accounts       []SSHAccount `json:"accounts"`
}

type SSHAccount struct {
	DeviceID        string   `json:"deviceId"`
	LoginUser       string   `json:"loginUser"`
	BackendUser     string   `json:"backendUser"`
	BackendKeyFile  string   `json:"backendKeyFile"`
	AllowedCommands []string `json:"allowedCommands"`
}

func parsePublicKey(text string) (ssh.PublicKey, error) {
	key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(text))
	if err != nil || len(options) != 0 || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("invalid SSH public key")
	}
	if _, ok := key.(*ssh.Certificate); ok {
		return nil, errors.New("SSH certificates are not supported in this mode")
	}
	return key, nil
}

func SSHCredentialID(publicKey string) (string, error) {
	key, err := parsePublicKey(publicKey)
	if err != nil {
		return "", err
	}
	return ssh.FingerprintSHA256(key), nil
}

func validAddress(s string, listen bool) bool {
	host, port, err := net.SplitHostPort(s)
	p, nerr := strconv.Atoi(port)
	return err == nil && nerr == nil && p > 0 && p <= 65535 &&
		((listen && (host == "" || net.ParseIP(host) != nil)) || (!listen && host != ""))
}

func (c SSHConfig) Validate() error {
	ids, addresses := map[string]bool{}, map[string]bool{}
	for _, s := range c.Services {
		if strings.TrimSpace(s.ID) == "" || ids[s.ID] || addresses[s.ListenAddress] ||
			!validAddress(s.ListenAddress, true) || !validAddress(s.TargetAddress, false) ||
			s.ListenAddress == s.TargetAddress || s.MaxConnections < 0 || s.MaxConnections > 256 {
			return errors.New("invalid SSH service")
		}
		if _, err := parsePublicKey(s.BackendHostKey); err != nil {
			return err
		}
		ids[s.ID], addresses[s.ListenAddress] = true, true
		seen := map[[2]string]bool{}
		for _, a := range s.Accounts {
			k := [2]string{a.DeviceID, a.LoginUser}
			if strings.TrimSpace(a.DeviceID) == "" || strings.TrimSpace(a.LoginUser) == "" ||
				strings.TrimSpace(a.BackendUser) == "" || !filepath.IsLocal(a.BackendKeyFile) ||
				filepath.Base(a.BackendKeyFile) != a.BackendKeyFile || strings.ContainsAny(a.BackendKeyFile, "/\\") ||
				seen[k] || len(a.AllowedCommands) == 0 {
				return errors.New("invalid SSH backend account")
			}
			seen[k] = true
			for _, cmd := range a.AllowedCommands {
				if strings.TrimSpace(cmd) == "" || len(cmd) > 8192 || strings.ContainsRune(cmd, 0) {
					return errors.New("invalid SSH command")
				}
			}
		}
		if len(s.Accounts) == 0 {
			return errors.New("SSH service requires backend accounts")
		}
	}
	return nil
}

func (r *Registry) sshHostSigner() (ssh.Signer, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var stored struct {
		PrivateKey string `json:"privateKey"`
	}
	found, err := r.store.Load(sshHostStorage, &stored)
	if err != nil {
		return nil, err
	}
	if !found {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		stored.PrivateKey = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		if err := r.store.Save(sshHostStorage, stored); err != nil {
			return nil, err
		}
	}
	return ssh.ParsePrivateKey([]byte(stored.PrivateKey))
}

func (r *Registry) SSHHostPublicKey() (string, error) {
	signer, err := r.sshHostSigner()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), nil
}

type sshAccount struct {
	SSHAccount
	signer ssh.Signer
}

type sshService struct {
	SSHService
	hostKey  ssh.PublicKey
	accounts map[[2]string]sshAccount
	listener net.Listener
	slots    chan struct{}
}

type SSHServers struct {
	cancel    context.CancelFunc
	services  []*sshService
	wg        sync.WaitGroup
	closeOnce sync.Once
}

func loadSSHService(c SSHService, keyRoot string) (*sshService, error) {
	host, err := parsePublicKey(c.BackendHostKey)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(keyRoot)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	limit := c.MaxConnections
	if limit == 0 {
		limit = 32
	}
	s := &sshService{SSHService: c, hostKey: host, accounts: map[[2]string]sshAccount{}, slots: make(chan struct{}, limit)}
	for _, a := range c.Accounts {
		f, err := root.Open(a.BackendKeyFile)
		if err != nil {
			return nil, err
		}
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() > 128<<10 {
			f.Close()
			return nil, errors.New("invalid backend SSH key file")
		}
		raw, err := io.ReadAll(io.LimitReader(f, (128<<10)+1))
		f.Close()
		if err != nil || len(raw) > 128<<10 {
			return nil, errors.New("invalid backend SSH key")
		}
		signer, err := ssh.ParsePrivateKey(raw)
		if err != nil {
			return nil, errors.New("backend SSH key must be a readable unencrypted private key")
		}
		s.accounts[[2]string{a.DeviceID, a.LoginUser}] = sshAccount{a, signer}
	}
	return s, nil
}

// StartSSHServices starts independent SSH protocol listeners. No kernel
// firewall manipulation, password authentication, or generic TCP fallback.
func StartSSHServices(parent context.Context, r *Registry, cfg SSHConfig, keyRoot string, audit func(string)) (*SSHServers, error) {
	if parent == nil || r == nil {
		return nil, errors.New("missing SSH identity context")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	g := &SSHServers{cancel: cancel}
	if len(cfg.Services) == 0 {
		return g, nil
	}
	signer, err := r.sshHostSigner()
	if err != nil {
		g.Close()
		return nil, err
	}
	for _, c := range cfg.Services {
		s, err := loadSSHService(c, keyRoot)
		if err != nil {
			g.Close()
			return nil, fmt.Errorf("SSH service %s: %w", c.ID, err)
		}
		s.listener, err = net.Listen("tcp", c.ListenAddress)
		if err != nil {
			g.Close()
			return nil, fmt.Errorf("SSH service %s: %w", c.ID, err)
		}
		g.services = append(g.services, s)
	}
	for _, s := range g.services {
		g.wg.Add(1)
		go func(s *sshService) {
			defer g.wg.Done()
			stop := context.AfterFunc(ctx, func() { _ = s.listener.Close() })
			defer stop()
			for {
				raw, err := s.listener.Accept()
				if err != nil {
					return
				}
				select {
				case s.slots <- struct{}{}:
					g.wg.Add(1)
					go func() {
						defer g.wg.Done()
						defer func() { <-s.slots }()
						s.serve(ctx, raw, r, signer, audit)
					}()
				default:
					raw.Close()
				}
			}
		}(s)
	}
	return g, nil
}

func (g *SSHServers) Close() {
	if g == nil {
		return
	}
	g.closeOnce.Do(func() {
		g.cancel()
		for _, s := range g.services {
			s.listener.Close()
		}
		g.wg.Wait()
	})
}

func (s *sshService) principal(r *Registry, fingerprint string) (Principal, error) {
	return r.Snapshot().Authorize(SSH, fingerprint, "ssh:"+s.ID, time.Now())
}

func (s *sshService) serve(parent context.Context, raw net.Conn, registry *Registry, signer ssh.Signer, audit func(string)) {
	defer raw.Close()
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	log := func(msg string) {
		if audit != nil {
			audit("Identity SSH " + s.ID + ": " + msg)
		}
	}
	conf := &ssh.ServerConfig{MaxAuthTries: 4, PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if _, ok := key.(*ssh.Certificate); ok {
			return nil, ErrDenied
		}
		id := ssh.FingerprintSHA256(key)
		p, err := s.principal(registry, id)
		if err != nil {
			return nil, ErrDenied
		}
		if _, ok := s.accounts[[2]string{p.DeviceID, meta.User()}]; !ok {
			return nil, ErrDenied
		}
		return &ssh.Permissions{Extensions: map[string]string{"credential": id}}, nil
	}}
	conf.AddHostKey(signer)
	_ = raw.SetDeadline(time.Now().Add(15 * time.Second))
	conn, channels, requests, err := ssh.NewServerConn(raw, conf)
	if err != nil {
		log("handshake denied or failed")
		return
	}
	defer conn.Close()
	_ = raw.SetDeadline(time.Time{})
	id := conn.Permissions.Extensions["credential"]
	p, err := s.principal(registry, id)
	if err != nil {
		return
	}
	account, ok := s.accounts[[2]string{p.DeviceID, conn.User()}]
	if !ok {
		return
	}
	log("authenticated device " + p.DeviceID)
	go ssh.DiscardRequests(requests)
	go func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				current, err := s.principal(registry, id)
				if err != nil || current.DeviceID != p.DeviceID || current.Owner != p.Owner {
					log("device authorization revoked or expired")
					cancel()
					return
				}
			}
		}
	}()
	// V1 supports one exec session per SSH connection. No arbitrary channel,
	// direct-tcpip, agent forwarding, shell or PTY is accepted.
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			return
		case incoming, ok := <-channels:
			if !ok {
				return
			}
			if incoming.ChannelType() != "session" {
				_ = incoming.Reject(ssh.Prohibited, "session only")
				continue
			}
			ch, reqs, err := incoming.Accept()
			if err != nil {
				return
			}
			defer ch.Close()
			s.exec(ctx, registry, id, p, account, ch, reqs, log)
			return
		}
	}
}

func (s *sshService) dial(ctx context.Context, account sshAccount) (*ssh.Client, func(), error) {
	dialer := net.Dialer{Timeout: 10 * time.Second}
	raw, err := dialer.DialContext(ctx, "tcp", s.TargetAddress)
	if err != nil {
		return nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	cleanup := func() { stop(); raw.Close() }
	_ = raw.SetDeadline(time.Now().Add(15 * time.Second))
	conf := &ssh.ClientConfig{User: account.BackendUser,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(account.signer)},
		HostKeyCallback: ssh.FixedHostKey(s.hostKey)}
	conn, chans, reqs, err := ssh.NewClientConn(raw, s.TargetAddress, conf)
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	client := ssh.NewClient(conn, chans, reqs)
	return client, func() { client.Close(); cleanup() }, nil
}

func (s *sshService) exec(ctx context.Context, r *Registry, id string, principal Principal, account sshAccount, ch ssh.Channel, requests <-chan *ssh.Request, log func(string)) {
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	var protocol string
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			return
		case req, ok := <-requests:
			if !ok {
				return
			}
			switch req.Type {
			case "env":
				var env struct{ Name, Value string }
				valid := ssh.Unmarshal(req.Payload, &env) == nil && env.Name == "GIT_PROTOCOL" &&
					(env.Value == "version=1" || env.Value == "version=2")
				if valid {
					protocol = env.Value
				}
				_ = req.Reply(valid, nil)
			case "exec":
				var payload struct{ Command string }
				p, err := s.principal(r, id)
				if err != nil || p.DeviceID != principal.DeviceID || p.Owner != principal.Owner ||
					ssh.Unmarshal(req.Payload, &payload) != nil || !slices.Contains(account.AllowedCommands, payload.Command) {
					_ = req.Reply(false, nil)
					log("exec denied for device " + principal.DeviceID)
					return
				}
				client, closeClient, err := s.dial(ctx, account)
				if err != nil {
					_ = req.Reply(false, nil)
					log("backend SSH authentication or host-key verification failed")
					return
				}
				defer closeClient()
				session, err := client.NewSession()
				if err != nil {
					_ = req.Reply(false, nil)
					return
				}
				defer session.Close()
				if protocol != "" {
					_ = session.Setenv("GIT_PROTOCOL", protocol)
				}
				session.Stdin, session.Stdout, session.Stderr = ch, ch, ch.Stderr()
				if err := session.Start(payload.Command); err != nil {
					_ = req.Reply(false, nil)
					return
				}
				_ = req.Reply(true, nil)
				go ssh.DiscardRequests(requests)
				err = session.Wait()
				code := 0
				if err != nil {
					code = 1
					var exit *ssh.ExitError
					if errors.As(err, &exit) && exit.ExitStatus() >= 0 {
						code = exit.ExitStatus()
					}
				}
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(code)}))
				_ = ch.CloseWrite()
				log("exec completed for device " + principal.DeviceID)
				return
			default:
				_ = req.Reply(false, nil)
			}
		}
	}
}
