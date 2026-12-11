package daemon

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dotwaffle/sshpd/client"
	"github.com/dotwaffle/sshpd/internal/store"
)

func TestKeyRevocationAfterBrowserAdmissionExpiry(t *testing.T) {
	h := testApp(t)
	u, err := h.app.store.CreateUser(t.Context(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	firstHeaders, firstKey := seedBrowser(t, h.app, u, "first-key")
	secondHeaders, _ := seedBrowser(t, h.app, u, "second-key")
	first := h.stream(t, firstHeaders)
	second := h.stream(t, secondHeaders)
	echoStream(t, first, "first login")
	echoStream(t, second, "second login")
	if err = h.app.store.Prune(t.Context(), time.Now().Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	adminFixture(t, h.app, AdminRequest{Action: "key-remove", Name: "alice", KeyID: base64.RawURLEncoding.EncodeToString(firstKey.ID)})
	if stats := h.app.relay.Stats(); stats.Attached != 1 {
		t.Fatal("expired login lost its revocation scope", stats.Attached)
	}
	echoStream(t, second, "other key remains active")
}

func TestBrowserLogoutAfterAdmissionExpiryClosesStreams(t *testing.T) {
	h := testApp(t)
	u, err := h.app.store.CreateUser(t.Context(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	invite := rand.Text() + rand.Text()
	if err = h.app.store.Invite(t.Context(), u.ID, invite, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte(invite))
	key := store.Credential{ID: []byte("expiring-key"), Data: []byte(`{"fixture":true}`)}
	if err = h.app.store.Register(t.Context(), u, hash[:], key, time.Now()); err != nil {
		t.Fatal(err)
	}
	secret := rand.Text() + rand.Text()
	expiry := time.Now().Add(80 * time.Millisecond)
	if _, err = h.app.store.CreateLogin(t.Context(), store.LoginInput{User: u, Credential: key, Secret: secret, Expires: expiry}); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody)
	r.Header.Set("Origin", h.app.cfg.PublicOrigin)
	r.AddCookie(&http.Cookie{Name: "__Host-sshpd", Value: secret})
	r.AddCookie(&http.Cookie{Name: "__Host-sshpd-profile", Value: rand.Text()})
	expiredHeaders := r.Header
	secondHeaders, _ := seedBrowser(t, h.app, u, "second-key")

	first := h.stream(t, expiredHeaders)
	second := h.stream(t, secondHeaders)
	echoStream(t, first, "before expiry")
	echoStream(t, second, "other active")

	time.Sleep(time.Until(expiry) + 20*time.Millisecond)

	checkReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/cookie?version=2&method=direct", http.NoBody)
	checkReq.Header = expiredHeaders.Clone()
	checkW := httptest.NewRecorder()
	h.app.ServeHTTP(checkW, checkReq)
	if checkW.Code != http.StatusFound || checkW.Header().Get("Location") != "/login?expired=1" {
		t.Fatalf("expected /login?expired=1 redirect, got %d %q", checkW.Code, checkW.Header().Get("Location"))
	}

	logoutReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/auth/logout", http.NoBody)
	logoutReq.Header = expiredHeaders.Clone()
	logoutReq.Header.Set("Origin", h.app.cfg.PublicOrigin)
	logoutW := httptest.NewRecorder()
	h.app.ServeHTTP(logoutW, logoutReq)
	if logoutW.Code != http.StatusNoContent {
		t.Fatalf("expired browser logout failed: %d %s", logoutW.Code, logoutW.Body.String())
	}
	if _, err = first.Read(make([]byte, 1)); !errors.Is(err, client.ErrGone) {
		t.Fatalf("expired browser stream survived logout: %v", err)
	}
	echoStream(t, second, "unrelated login survived")

	afterReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/cookie?version=2&method=direct", http.NoBody)
	afterReq.Header = expiredHeaders.Clone()
	afterW := httptest.NewRecorder()
	h.app.ServeHTTP(afterW, afterReq)
	if afterW.Code != http.StatusFound || afterW.Header().Get("Location") != "/login" {
		t.Fatalf("expected plain /login redirect after logout, got %d %q", afterW.Code, afterW.Header().Get("Location"))
	}
}
