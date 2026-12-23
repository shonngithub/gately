package identity

import (
	"errors"
	"sync"
)

// Storage is implemented by the existing Gately config.Store.
type Storage interface {
	Load(name string, v any) (bool, error)
	Save(name string, v any) error
}

const storageName = "identity-policy"

// Registry serializes changes and publishes only successfully persisted policy
// snapshots. Callers must not mutate snapshots concurrently with Replace.
type Registry struct {
	mu     sync.RWMutex
	store  Storage
	policy Policy
	// Invitations are short-lived, in-memory only. A restart invalidates them.
	invites map[[32]byte]enrollmentInvite
}

func clonePolicy(p Policy) Policy {
	return Policy{
		Revision:    p.Revision,
		Devices:     append([]Device(nil), p.Devices...),
		Credentials: append([]Credential(nil), p.Credentials...),
		Grants:      append([]Grant(nil), p.Grants...),
	}
}

func OpenRegistry(store Storage) (*Registry, error) {
	if store == nil {
		return nil, errors.New("missing identity storage")
	}
	r := &Registry{store: store}
	if _, err := store.Load(storageName, &r.policy); err != nil {
		return nil, err
	}
	if err := r.policy.Validate(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Registry) Snapshot() Policy {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return clonePolicy(r.policy)
}

func (r *Registry) Replace(p Policy) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if p.Revision != r.policy.Revision {
		return ErrConflict
	}
	if err := r.saveLocked(clonePolicy(p)); err != nil {
		return err
	}
	// Explicit policy modifications invalidate outstanding invitations.
	// Certificates already issued remain governed by the persisted policy.
	clear(r.invites)
	return nil
}

func (r *Registry) saveLocked(p Policy) error {
	if err := p.Validate(); err != nil {
		return err
	}
	p.Revision = r.policy.Revision + 1
	if err := r.store.Save(storageName, p); err != nil {
		return err
	}
	r.policy = p
	return nil
}

func (r *Registry) RevokeDevice(id string) error {
	if id == "" {
		return ErrDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	p := clonePolicy(r.policy)
	found := false
	for i := range p.Devices {
		if p.Devices[i].ID == id {
			p.Devices[i].Revoked = true
			found = true
		}
	}
	if !found {
		return ErrDenied
	}
	if err := r.saveLocked(p); err != nil {
		return err
	}
	r.removeDeviceInvitesLocked(id)
	return nil
}

func (r *Registry) RevokeCredential(method Method, id string) error {
	if !validMethod(method) || id == "" {
		return ErrDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	p := clonePolicy(r.policy)
	found := false
	for i := range p.Credentials {
		if p.Credentials[i].Method == method && p.Credentials[i].ID == id {
			p.Credentials[i].Revoked = true
			found = true
		}
	}
	if !found {
		return ErrDenied
	}
	return r.saveLocked(p)
}
