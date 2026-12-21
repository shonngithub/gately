package identity

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	EnrollmentTTL         = 10 * time.Minute
	maxInvites            = 128
	maxEnrollmentAttempts = 5
)

var (
	ErrEnrollmentDenied = errors.New("invalid, expired or consumed enrollment invitation")
	ErrEnrollmentCSR    = errors.New("invalid client CSR")
	ErrEnrollmentLimit  = errors.New("too many outstanding enrollment invitations")
	enrollmentDeviceID  = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
	enrollmentToken     = regexp.MustCompile("^gately1\\.([A-Za-z0-9][A-Za-z0-9._-]{0,63})\\.([A-Za-z0-9_-]{43})$")
)

// EnrollmentInfo is safe to list in the administration UI. It contains
// neither the registration code nor its full digest.
type EnrollmentInfo struct {
	ID        string    `json:"id"`
	DeviceID  string    `json:"deviceId"`
	ExpiresAt time.Time `json:"expiresAt"`
}

type EnrollmentInvitation struct {
	EnrollmentInfo
	Code string `json:"code"`
}

type enrollmentInvite struct {
	EnrollmentInfo
	attempts int
}

func (r *Registry) enrollmentAllowedLocked(deviceID string, now time.Time) bool {
	known := false
	for _, d := range r.policy.Devices {
		if d.ID == deviceID && !d.Revoked {
			known = true
			break
		}
	}
	if !known {
		return false
	}
	for _, g := range r.policy.Grants {
		if g.DeviceID == deviceID && g.Method == MTLS && strings.HasPrefix(g.ServiceID, "listener:") &&
			len(g.ServiceID) > len("listener:") && now.Before(g.ExpiresAt) {
			return true
		}
	}
	return false
}

func (r *Registry) liveInviteLocked(inv enrollmentInvite, now time.Time) bool {
	return now.Before(inv.ExpiresAt) && inv.attempts < maxEnrollmentAttempts &&
		r.enrollmentAllowedLocked(inv.DeviceID, now)
}

func (r *Registry) pruneInvitesLocked(now time.Time) {
	for digest, inv := range r.invites {
		if !r.liveInviteLocked(inv, now) {
			delete(r.invites, digest)
		}
	}
}

func (r *Registry) removeDeviceInvitesLocked(deviceID string) {
	for digest, inv := range r.invites {
		if inv.DeviceID == deviceID {
			delete(r.invites, digest)
		}
	}
}

// CreateEnrollmentInvite requires an active, already authorized device.
// The administrator receives the random 256-bit code exactly once. Only
// its digest is kept in memory, never in policy, logs, or backups.
func (r *Registry) CreateEnrollmentInvite(deviceID string, now time.Time) (EnrollmentInvitation, error) {
	if !enrollmentDeviceID.MatchString(deviceID) || now.IsZero() {
		return EnrollmentInvitation{}, ErrEnrollmentDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.enrollmentAllowedLocked(deviceID, now) {
		return EnrollmentInvitation{}, ErrEnrollmentDenied
	}
	r.pruneInvitesLocked(now)
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return EnrollmentInvitation{}, err
	}
	code := "gately1." + deviceID + "." + base64.RawURLEncoding.EncodeToString(random[:])
	digest := sha256.Sum256([]byte(code))
	info := EnrollmentInfo{ID: hex.EncodeToString(digest[:16]), DeviceID: deviceID, ExpiresAt: now.Add(EnrollmentTTL)}
	// At most one outstanding code per device. Regeneration invalidates the old one.
	r.removeDeviceInvitesLocked(deviceID)
	if len(r.invites) >= maxInvites {
		return EnrollmentInvitation{}, ErrEnrollmentLimit
	}
	if r.invites == nil {
		r.invites = make(map[[32]byte]enrollmentInvite)
	}
	r.invites[digest] = enrollmentInvite{EnrollmentInfo: info}
	return EnrollmentInvitation{EnrollmentInfo: info, Code: code}, nil
}

func (r *Registry) EnrollmentInvites(now time.Time) []EnrollmentInfo {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneInvitesLocked(now)
	out := make([]EnrollmentInfo, 0, len(r.invites))
	for _, inv := range r.invites {
		out = append(out, inv.EnrollmentInfo)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (r *Registry) RevokeEnrollmentInvite(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for digest, inv := range r.invites {
		if inv.ID == id {
			delete(r.invites, digest)
		}
	}
}

// CheckEnrollmentInvite is used only for a cheap preflight before body reads
// and the framework's security entry check. It never consumes an invitation.
func (r *Registry) CheckEnrollmentInvite(code string, now time.Time) bool {
	if len(code) > 116 || !enrollmentToken.MatchString(code) {
		return false
	}
	digest := sha256.Sum256([]byte(code))
	r.mu.RLock()
	defer r.mu.RUnlock()
	inv, ok := r.invites[digest]
	return ok && r.liveInviteLocked(inv, now)
}

// RedeemEnrollmentInvite binds the code to its original device, checks
// proof of possession, persists the credential, then consumes the code,
// all while holding the same lock. Concurrent redemptions cannot issue
// twice. A restart also discards the code; failed persistence never grants
// access. A valid invitation may attempt at most five CSR submissions.
func (r *Registry) RedeemEnrollmentInvite(code, csrPEM string, now time.Time) (IssuedCertificate, error) {
	if len(code) > 116 || !enrollmentToken.MatchString(code) {
		return IssuedCertificate{}, ErrEnrollmentDenied
	}
	digest := sha256.Sum256([]byte(code))
	r.mu.Lock()
	defer r.mu.Unlock()
	inv, ok := r.invites[digest]
	if !ok || !r.liveInviteLocked(inv, now) {
		return IssuedCertificate{}, ErrEnrollmentDenied
	}
	inv.attempts++
	r.invites[digest] = inv
	csr, err := parseClientCSR(csrPEM)
	if err != nil {
		return IssuedCertificate{}, ErrEnrollmentCSR
	}
	result, err := r.issueClientCertificateLocked(inv.DeviceID, csr, now)
	if err != nil {
		return IssuedCertificate{}, err
	}
	delete(r.invites, digest)
	return result, nil
}
