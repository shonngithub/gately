package identity

import (
	"errors"
	"testing"
	"time"
)

func TestAuthorize(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, method := range []Method{WebAuthn, MTLS, SSH} {
		t.Run(string(method), func(t *testing.T) {
			for _, tc := range []struct {
				name        string
				change      func(*Policy)
				id, service string
				allow       bool
			}{
				{"valid", nil, "key-a", "git", true},
				{"unknown credential", nil, "key-b", "git", false},
				{"wrong service", nil, "key-a", "ssh", false},
				{"device revoked", func(p *Policy) { p.Devices[0].Revoked = true }, "key-a", "git", false},
				{"credential revoked", func(p *Policy) { p.Credentials[0].Revoked = true }, "key-a", "git", false},
				{"credential expired", func(p *Policy) { p.Credentials[0].ExpiresAt = now }, "key-a", "git", false},
				{"grant expired", func(p *Policy) { p.Grants[0].ExpiresAt = now }, "key-a", "git", false},
				{"grant no expiry", func(p *Policy) { p.Grants[0].ExpiresAt = time.Time{} }, "key-a", "git", false},
				{"no grant", func(p *Policy) { p.Grants = nil }, "key-a", "git", false},
				{"duplicate credential", func(p *Policy) { p.Credentials = append(p.Credentials, p.Credentials[0]) }, "key-a", "git", false},
				{"duplicate device", func(p *Policy) { p.Devices = append(p.Devices, p.Devices[0]) }, "key-a", "git", false},
				{"wrong method", func(p *Policy) { p.Grants[0].Method = Method("other") }, "key-a", "git", false},
				{"other device grant", func(p *Policy) { p.Grants[0].DeviceID = "device-b" }, "key-a", "git", false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					p := Policy{
						Devices:     []Device{{ID: "device-a", Owner: "user-a"}},
						Credentials: []Credential{{ID: "key-a", DeviceID: "device-a", Method: method}},
						Grants:      []Grant{{DeviceID: "device-a", ServiceID: "git", Method: method, ExpiresAt: now.Add(time.Minute)}},
					}
					if tc.change != nil {
						tc.change(&p)
					}
					got, err := p.Authorize(method, tc.id, tc.service, now)
					if tc.allow {
						if err != nil || got.DeviceID != "device-a" || got.Owner != "user-a" {
							t.Fatalf("got %+v, %v", got, err)
						}
					} else if !errors.Is(err, ErrDenied) || got != (Principal{}) {
						t.Fatalf("expected denial, got %+v, %v", got, err)
					}
				})
			}
		})
	}
}
