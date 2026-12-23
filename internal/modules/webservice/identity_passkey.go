package webservice

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/wangwanjie/gately/internal/identity"
	"github.com/wangwanjie/gately/internal/webauthn"
)

const identitySessionTTL = 15 * time.Minute

func (l Listener) validateIdentityWeb() error {
	if l.Default.IdentityPasskey {
		return errors.New("identity Passkey requires an exact named site")
	}
	for _, s := range l.Sites {
		if !s.IdentityPasskey {
			continue
		}
		if !l.TLS || l.PlainHTTP != "" || l.HTTPPort != 0 || !s.WebAuth || !s.SharedUsers ||
			s.BasicAuth || s.AdminPass || s.PassAuthCookies || s.Knock != "" || s.KnockGrant.Rule != "" || s.ForwardAuth.URL != "" {
			return errors.New("identity Passkey requires HTTPS, shared Web users, and no alternate authentication or forwarded auth cookies")
		}
		if len(s.Domains) == 0 {
			return errors.New("identity Passkey requires an exact domain")
		}
		for _, d := range s.Domains {
			if d == "" || strings.ContainsAny(d, "*{}") || net.ParseIP(d) != nil {
				return errors.New("identity Passkey requires exact DNS domains")
			}
		}
	}
	return nil
}

func identityAuthPath(path string) bool {
	return path == authPath || strings.HasPrefix(path, authPath+"/")
}

func strictPasskeyOrigin(r *http.Request) bool {
	u, err := url.Parse(r.Header.Get("Origin"))
	return err == nil && u.Scheme == "https" && u.User == nil && u.Path == "" &&
		u.RawQuery == "" && u.Fragment == "" && strings.EqualFold(u.Host, r.Host)
}

func (a *authenticator) passkeyPrincipal(s Site, u AuthUser, credID string, now time.Time) bool {
	if a.identityRegistry == nil || u.ID == "" || s.scope == "" || credID == "" {
		return false
	}
	for _, c := range u.Passkeys {
		if c.ID == credID {
			p, err := a.identityRegistry.Snapshot().Authorize(identity.WebAuthn, credID, "site:"+s.scope, now)
			return err == nil && p.Owner == u.ID
		}
	}
	return false
}

func (a *authenticator) issueIdentityPasskey(w http.ResponseWriter, r *http.Request, s Site, u AuthUser, cred webauthn.Credential) bool {
	if r.TLS == nil || !passkeyHostAllowed(r, s) ||
		!a.passkeyPrincipal(s, u, cred.ID, time.Now()) {
		return false
	}
	sess := siteSession{User: u.Name, Host: hostOnly(r.Host), Scope: s.scope, Shared: true,
		Cred: a.sharedCred(u), PasskeyID: cred.ID}
	http.SetCookie(w, &http.Cookie{Name: cookieName(s), Value: a.signBlob("session", sess, identitySessionTTL),
		Path: "/", Expires: time.Now().Add(identitySessionTTL), HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	return true
}

func (a *authenticator) validIdentityPasskey(r *http.Request, s Site) bool {
	if a == nil || r.TLS == nil || !a.passkeyOn.Load() || !passkeyHostAllowed(r, s) {
		return false
	}
	sess, ok := a.cookieSession(r, s)
	if !ok || sess == nil || !sess.Shared || sess.Scope != s.scope || sess.Host != hostOnly(r.Host) || sess.PasskeyID == "" {
		return false
	}
	u, ok := a.shared.get().users[sess.User]
	return ok && a.passkeyPrincipal(s, u, sess.PasskeyID, time.Now())
}

func (h *siteHandler) identityPasskeyAccess(w http.ResponseWriter, r *http.Request) bool {
	if r.TLS == nil || !passkeyHostAllowed(r, h.site) || h.auth == nil || h.auth.identityRegistry == nil {
		http.Error(w, "Identity unavailable", http.StatusForbidden)
		return false
	}
	if identityAuthPath(r.URL.Path) || h.auth.validIdentityPasskey(r, h.site) {
		return true
	}
	if isBrowser(r) && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		http.Redirect(w, r, authPath+"/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
		return false
	}
	http.Error(w, "Passkey required", http.StatusUnauthorized)
	return false
}
