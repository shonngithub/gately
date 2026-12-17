package identity

import (
	"errors"
	"strings"
)

func (p Policy) Validate() error {
	devices := make(map[string]bool, len(p.Devices))
	for _, d := range p.Devices {
		if strings.TrimSpace(d.ID) == "" || strings.TrimSpace(d.Owner) == "" || devices[d.ID] {
			return errors.New("invalid or duplicate device")
		}
		devices[d.ID] = true
	}
	type key struct {
		method Method
		id     string
	}
	credentials := make(map[key]bool, len(p.Credentials))
	for _, c := range p.Credentials {
		k := key{c.Method, c.ID}
		if !validMethod(c.Method) || strings.TrimSpace(c.ID) == "" || !devices[c.DeviceID] || credentials[k] {
			return errors.New("invalid or duplicate credential")
		}
		credentials[k] = true
	}
	for _, g := range p.Grants {
		if !devices[g.DeviceID] || !validMethod(g.Method) || strings.TrimSpace(g.ServiceID) == "" || g.ExpiresAt.IsZero() {
			return errors.New("invalid service grant")
		}
	}
	return nil
}
