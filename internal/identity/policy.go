// Package identity provides explicit credential-to-device authorization.
// It does not authenticate network connections; protocol adapters must verify
// proof of possession before calling Authorize.
package identity

import (
	"errors"
	"strings"
	"time"
)

type Method string

const (
	WebAuthn Method = "webauthn"
	MTLS     Method = "mtls"
	SSH      Method = "ssh"
)

var ErrDenied = errors.New("identity authorization denied")
var ErrConflict = errors.New("identity policy has changed; reload before saving")

type Device struct {
	Name    string `json:"name,omitempty"`
	ID      string `json:"id"`
	Owner   string `json:"owner"`
	Revoked bool   `json:"revoked"`
}

type Credential struct {
	ID        string    `json:"id"`
	DeviceID  string    `json:"deviceId"`
	Method    Method    `json:"method"`
	Revoked   bool      `json:"revoked"`
	ExpiresAt time.Time `json:"expiresAt"`
}

type Grant struct {
	DeviceID  string    `json:"deviceId"`
	ServiceID string    `json:"serviceId"`
	Method    Method    `json:"method"`
	ExpiresAt time.Time `json:"expiresAt"`
}

type Policy struct {
	Revision    uint64       `json:"revision"`
	Devices     []Device     `json:"devices"`
	Credentials []Credential `json:"credentials"`
	Grants      []Grant      `json:"grants"`
}

type Principal struct {
	DeviceID     string
	Owner        string
	CredentialID string
	Method       Method
}

func validMethod(m Method) bool {
	return m == WebAuthn || m == MTLS || m == SSH
}

// Authorize evaluates an immutable policy snapshot at now. No IP fallback.
// A credential ID must be derived from a successfully verified protocol proof,
// not from a client-supplied header or a claimed device ID.
func (p Policy) Authorize(method Method, credentialID, serviceID string, now time.Time) (Principal, error) {
	deny := Principal{}
	if !validMethod(method) || strings.TrimSpace(credentialID) == "" || strings.TrimSpace(serviceID) == "" || now.IsZero() {
		return deny, ErrDenied
	}
	var c Credential
	n := 0
	for _, v := range p.Credentials {
		if v.ID == credentialID && v.Method == method {
			c = v
			n++
		}
	}
	if n != 1 || c.Revoked || c.DeviceID == "" || (!c.ExpiresAt.IsZero() && !now.Before(c.ExpiresAt)) {
		return deny, ErrDenied
	}
	var d Device
	n = 0
	for _, v := range p.Devices {
		if v.ID == c.DeviceID {
			d = v
			n++
		}
	}
	if n != 1 || d.Revoked || strings.TrimSpace(d.Owner) == "" {
		return deny, ErrDenied
	}
	for _, g := range p.Grants {
		if g.DeviceID == d.ID && g.ServiceID == serviceID && g.Method == method &&
			!g.ExpiresAt.IsZero() && now.Before(g.ExpiresAt) {
			return Principal{DeviceID: d.ID, Owner: d.Owner, CredentialID: c.ID, Method: method}, nil
		}
	}
	return deny, ErrDenied
}
