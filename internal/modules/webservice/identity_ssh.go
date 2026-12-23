package webservice

import (
	"context"
	"net/http"
	"path/filepath"
	"time"

	"github.com/wangwanjie/gately/internal/httpx"
	"github.com/wangwanjie/gately/internal/identity"
	"github.com/wangwanjie/gately/internal/module"
)

func (m *Module) stopIdentitySSHLocked() {
	if m.identitySSH != nil {
		m.identitySSH.Close()
		m.identitySSH = nil
	}
}

func (m *Module) startIdentitySSHLocked() error {
	var cfg identity.SSHConfig
	if _, err := m.store.Load(identity.SSHConfigName, &cfg); err != nil {
		return err
	}
	if m.ctx == nil || !m.cfg.Settings.Enable || len(cfg.Services) == 0 {
		return nil
	}
	g, err := identity.StartSSHServices(m.ctx, m.auth.identityRegistry, cfg,
		filepath.Join(m.store.Dir(), "identity-ssh-keys"), func(msg string) { m.logs.Logger("").Infof("%s", msg) })
	if err != nil {
		return err
	}
	m.identitySSH = g
	return nil
}

func (m *Module) registerIdentitySSHRoutes(r module.Router) {
	probeSlots := make(chan struct{}, 4)
	r.HandleFunc("POST /identity/ssh/backend-key", func(w http.ResponseWriter, req *http.Request) {
		key, err := identity.GenerateSSHBackendKey(filepath.Join(m.store.Dir(), "identity-ssh-keys"))
		if err != nil {
			http.Error(w, "Backend key generation failed", http.StatusInternalServerError)
			return
		}
		m.logs.Logger("").Infof("Identity SSH backend key generated: %s", key.File)
		httpx.OK(w, key)
	})
	r.HandleFunc("POST /identity/ssh/test-backend", func(w http.ResponseWriter, req *http.Request) {
		var input identity.SSHBackendProbe
		if err := httpx.ReadJSON(req, &input); err != nil {
			http.Error(w, "Invalid backend probe", http.StatusBadRequest)
			return
		}
		select {
		case probeSlots <- struct{}{}:
			defer func() { <-probeSlots }()
		default:
			http.Error(w, "Too many backend probes", http.StatusTooManyRequests)
			return
		}
		ctx, cancel := context.WithTimeout(req.Context(), 20*time.Second)
		defer cancel()
		if err := identity.ProbeSSHBackend(ctx, filepath.Join(m.store.Dir(), "identity-ssh-keys"), input); err != nil {
			http.Error(w, "Backend SSH connection or authentication failed; check address, pinned host key, user and key file", http.StatusBadRequest)
			return
		}
		httpx.OK(w, map[string]bool{"ok": true})
	})
	r.HandleFunc("GET /identity/ssh", func(w http.ResponseWriter, req *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		var cfg identity.SSHConfig
		if _, err := m.store.Load(identity.SSHConfigName, &cfg); err != nil {
			http.Error(w, "SSH config unavailable", http.StatusInternalServerError)
			return
		}
		httpx.OK(w, cfg)
	})
	r.HandleFunc("PUT /identity/ssh", func(w http.ResponseWriter, req *http.Request) {
		var cfg identity.SSHConfig
		if err := httpx.ReadJSON(req, &cfg); err != nil {
			http.Error(w, "Invalid SSH config", http.StatusBadRequest)
			return
		}
		if err := cfg.Validate(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		// Stop old listeners before applying changed authorization or backend
		// credentials. Failure leaves SSH closed rather than using old rules.
		m.stopIdentitySSHLocked()
		if err := m.store.Save(identity.SSHConfigName, cfg); err != nil {
			http.Error(w, "SSH config save failed; SSH listeners stopped", http.StatusInternalServerError)
			return
		}
		if err := m.startIdentitySSHLocked(); err != nil {
			m.logs.Logger("").Errorf("Identity SSH configuration start failed: %v", err)
			http.Error(w, "SSH config saved but listeners failed to start", http.StatusConflict)
			return
		}
		m.logs.Logger("").Infof("Identity SSH configuration updated")
		httpx.OK(w, cfg)
	})
	r.HandleFunc("POST /identity/ssh/fingerprint", func(w http.ResponseWriter, req *http.Request) {
		var input struct {
			PublicKey string `json:"publicKey"`
		}
		if err := httpx.ReadJSON(req, &input); err != nil {
			http.Error(w, "Invalid public key", http.StatusBadRequest)
			return
		}
		id, err := identity.SSHCredentialID(input.PublicKey)
		if err != nil {
			http.Error(w, "Invalid public key", http.StatusBadRequest)
			return
		}
		httpx.OK(w, map[string]string{"id": id})
	})
	r.HandleFunc("POST /identity/ssh/host-key", func(w http.ResponseWriter, req *http.Request) {
		if m.auth == nil || m.auth.identityRegistry == nil {
			http.Error(w, "Identity unavailable", http.StatusServiceUnavailable)
			return
		}
		key, err := m.auth.identityRegistry.SSHHostPublicKey()
		if err != nil {
			http.Error(w, "SSH host key unavailable", http.StatusInternalServerError)
			return
		}
		httpx.OK(w, map[string]string{"publicKey": key})
	})
}
