package auth_test

// eden-biz#741: the eden-biz admin API seals sso_configs.client_secret at rest
// ("enc:<base64>", eden-biz go/internal/crypto.EncryptSecret), and this
// service handed the stored value straight to oauth2.Config.ClientSecret. Every
// tenant that configured SSO through the admin API therefore sent ciphertext to
// its IdP and got invalid_client.
//
// Each half was self-consistent, which is why it survived: the admin API's
// tests round-trip its own envelope, and these tests used plaintext secrets.
// So the tests below store the secret EXACTLY as the admin API writes it and
// drive the real seam: InitiateOIDC mints the state, GET /auth/oidc/callback
// runs the code exchange against a fake IdP token endpoint that, like a real
// IdP, rejects any secret but the right one, and records every secret it is
// shown (client_secret_basic and client_secret_post alike).
//
// Test list (outermost first):
//   - a sealed secret is opened before the exchange; the IdP sees plaintext
//   - a plaintext secret (ensure-aocyber-sso rows) passes through unchanged,
//     with or without a decrypter, and the decrypter is not consulted
//   - a sealed secret with no decrypter fails the login with
//     ErrSSOClientSecretUnavailable, and the IdP is never shown the ciphertext
//   - a decrypt failure fails the same way; the decrypter's own error text
//     (which may quote its input) is not passed on
//   - a decrypter that returns a still-sealed value is refused
//   - a decrypter that returns an empty secret with no error is refused the
//     same way, and the IdP token endpoint is never called
//   - an empty stored secret (no prefix) is refused too: this service is a
//     confidential client, so "" is a missing secret, not a public client,
//     and oauth2 would otherwise send the IdP an empty password
//   - wrong tenant: A's login opens and sends only A's secret, whichever
//     tenant logged in first, and a state re-pointed at B is a 400 that opens
//     nothing
//   - a rotated secret is picked up by the next login (no stale cached client)
//   - no log line and no returned error carries the plaintext or the ciphertext
//
// Fixtures are hand-built: the sealing below is eden-biz's envelope written
// out with this repository's platform/encryption (the AES-256-GCM primitive
// eden-biz's crypto package wraps), not generated data.

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.aocyber.ai/eden-platform-go/platform/auth"
	"go.aocyber.ai/eden-platform-go/platform/devstore"
	"go.aocyber.ai/eden-platform-go/platform/encryption"
)

// sealedSecretKey is a fixture AES-256 key standing in for eden-biz's
// SSO_ENCRYPTION_KEY. One key seals every tenant's row, as in eden-biz.
var sealedSecretKey = []byte("741-fixture-key-0123456789abcdef")

const sealedSecretClientID = "eden-biz-client"

// sealLikeEdenBizAdmin returns plaintext sealed exactly as eden-biz's admin
// API stores it: "enc:" + base64.StdEncoding(AES-256-GCM(nonce||ciphertext)),
// mirroring eden-biz go/internal/crypto.EncryptSecret line for line.
func sealLikeEdenBizAdmin(t *testing.T, plaintext string) string {
	t.Helper()
	enc, err := encryption.New(sealedSecretKey, sealedSecretKey)
	if err != nil {
		t.Fatalf("encryption.New: %v", err)
	}
	ct, err := enc.Encrypt([]byte(plaintext))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	return auth.SealedClientSecretPrefix + base64.StdEncoding.EncodeToString(ct)
}

// edenBizOpen mirrors eden-biz go/internal/crypto.DecryptSecret with a key set.
func edenBizOpen(stored string) (string, error) {
	body, ok := strings.CutPrefix(stored, auth.SealedClientSecretPrefix)
	if !ok {
		return stored, nil
	}
	data, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return "", fmt.Errorf("crypto: base64 decode: %w", err)
	}
	enc, err := encryption.New(sealedSecretKey, sealedSecretKey)
	if err != nil {
		return "", err
	}
	pt, err := enc.Decrypt(data)
	if err != nil {
		return "", fmt.Errorf("crypto: decrypt: %w", err)
	}
	return string(pt), nil
}

// recordingDecrypter is a ClientSecretDecrypter that records every stored
// value it is asked to open. open overrides the eden-biz behavior.
type recordingDecrypter struct {
	mu     sync.Mutex
	opened []string
	open   func(stored string) (string, error)
}

func (d *recordingDecrypter) decrypt(_ context.Context, stored string) (string, error) {
	d.mu.Lock()
	d.opened = append(d.opened, stored)
	open := d.open
	d.mu.Unlock()
	if open != nil {
		return open(stored)
	}
	return edenBizOpen(stored)
}

func (d *recordingDecrypter) calls() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.opened...)
}

// sealedTenant is one company whose SSOConfig secret is stored as Stored and
// whose IdP accepts only Plain.
type sealedTenant struct {
	ID     uuid.UUID
	Slug   string
	IdP    *fakePKCEOP
	Plain  string
	Stored string
}

type sealedWorld struct {
	t     *testing.T
	store auth.AuthStore
	jwt   *auth.JWTManager
	svc   *auth.SSOService
	mux   *http.ServeMux
	dec   *recordingDecrypter
}

// newSealedWorld builds an SSOService over a fresh in-memory store. withDecrypter
// false builds it exactly as pre-#741 callers do: NewSSOService with no options.
func newSealedWorld(t *testing.T, withDecrypter bool) *sealedWorld {
	t.Helper()
	jwtManager, err := auth.NewJWTManager(auth.JWTConfig{
		Issuer:             "eden-platform-test",
		AccessTokenExpiry:  time.Minute,
		RefreshTokenExpiry: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewJWTManager: %v", err)
	}
	w := &sealedWorld{
		t:     t,
		store: devstore.NewMemoryBackend().AuthStore(),
		jwt:   jwtManager,
		dec:   &recordingDecrypter{},
	}
	if withDecrypter {
		w.svc = auth.NewSSOService(w.store, jwtManager, "https://api.example.test", auth.WithClientSecretDecrypter(w.dec.decrypt))
	} else {
		w.svc = auth.NewSSOService(w.store, jwtManager, "https://api.example.test")
	}
	allowLoopbackIdPForTest(w.svc)
	w.mux = http.NewServeMux()
	w.svc.RegisterHTTPHandlers(w.mux)
	return w
}

// addTenant creates a company whose IdP accepts only plain, and stores its
// SSOConfig secret sealed (as the admin API writes it) or as plaintext.
func (w *sealedWorld) addTenant(slug, plain string, sealed bool) sealedTenant {
	w.t.Helper()
	ctx := context.Background()
	id, err := w.store.CreateCompany(ctx, "Tenant "+slug, slug, "standalone")
	if err != nil {
		w.t.Fatalf("CreateCompany(%s): %v", slug, err)
	}
	op := newFakePKCEOP(w.t, sealedSecretClientID, "", "")
	op.requiredSecret = plain
	stored := plain
	if sealed {
		stored = sealLikeEdenBizAdmin(w.t, plain)
	}
	ten := sealedTenant{ID: id, Slug: slug, IdP: op, Plain: plain, Stored: stored}
	w.writeSecret(ten, stored)
	return ten
}

// writeSecret upserts ten's SSOConfig with stored as its client_secret column.
func (w *sealedWorld) writeSecret(ten sealedTenant, stored string) {
	w.t.Helper()
	if err := w.store.UpsertSSOConfig(context.Background(), auth.SSOConfig{
		CompanyID:            ten.ID,
		Provider:             "oidc",
		IssuerURL:            ten.IdP.srv.URL,
		ClientID:             sealedSecretClientID,
		ClientSecret:         stored,
		IsActive:             true,
		JITEnabled:           true,
		EmailDomainAllowlist: []string{ten.Slug + ".example"},
	}); err != nil {
		w.t.Fatalf("UpsertSSOConfig(%s): %v", ten.Slug, err)
	}
}

// callback completes a login for state through GET /auth/oidc/callback (the
// JSON branch) on svc's mux.
func (w *sealedWorld) callback(state string) *httptest.ResponseRecorder {
	w.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/auth/oidc/callback?code=fixture-code&state="+url.QueryEscape(state), nil)
	rec := httptest.NewRecorder()
	w.mux.ServeHTTP(rec, req)
	return rec
}

// login runs the whole flow for ten and returns the callback response.
func (w *sealedWorld) login(ten sealedTenant) *httptest.ResponseRecorder {
	w.t.Helper()
	ten.IdP.email = "person@" + ten.Slug + ".example"
	ten.IdP.name = "Person"
	_, state, err := w.svc.InitiateOIDC(context.Background(), ten.ID, "oidc", "json")
	if err != nil {
		w.t.Fatalf("InitiateOIDC(%s): %v", ten.Slug, err)
	}
	return w.callback(state)
}

// stateFromAnotherReplica mints a valid state for ten on a second SSOService
// that shares the JWT key and CAN open the secret: the callback then lands on
// w.svc, which is how a replica without the decrypter (or with the wrong key)
// sees a login started elsewhere. It isolates the callback path's handling.
func (w *sealedWorld) stateFromAnotherReplica(ten sealedTenant) string {
	w.t.Helper()
	other := auth.NewSSOService(w.store, w.jwt, "https://api.example.test",
		auth.WithClientSecretDecrypter(func(_ context.Context, stored string) (string, error) { return edenBizOpen(stored) }))
	allowLoopbackIdPForTest(other)
	ten.IdP.email = "person@" + ten.Slug + ".example"
	ten.IdP.name = "Person"
	_, state, err := other.InitiateOIDC(context.Background(), ten.ID, "oidc", "json")
	if err != nil {
		w.t.Fatalf("InitiateOIDC on the other replica (%s): %v", ten.Slug, err)
	}
	return state
}

func assertSignedIn(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusOK || !bodyHasToken(rec.Body.Bytes()) {
		t.Fatalf("callback = %d %q, want 200 with a token pair", rec.Code, rec.Body.String())
	}
}

func assertGenericFailure(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("callback status = %d, want 500", rec.Code)
	}
	if bodyHasToken(rec.Body.Bytes()) {
		t.Errorf("a failed login returned tokens: %q", rec.Body.String())
	}
	if got := strings.TrimSpace(rec.Body.String()); got != "authentication failed" {
		t.Errorf("callback body = %q, want the generic \"authentication failed\"", got)
	}
}

// assertNeverPresented fails if op was ever shown any of secrets.
func assertNeverPresented(t *testing.T, op *fakePKCEOP, what string, secrets ...string) {
	t.Helper()
	for _, got := range op.presented() {
		for _, s := range secrets {
			if got == s {
				t.Errorf("SECURITY (#741): the IdP token endpoint was shown %s", what)
			}
		}
	}
}

// 1. The bug: a secret stored by the admin API reaches the IdP decrypted.
func TestSSOClientSecret_SealedSecretIsOpenedBeforeTheExchange(t *testing.T) {
	w := newSealedWorld(t, true)
	a := w.addTenant("tenant-a", "tenant-a-live-oauth-secret", true)

	assertSignedIn(t, w.login(a))

	got := a.IdP.presented()
	if len(got) != 1 || got[0] != a.Plain {
		t.Errorf("IdP was shown %d secret(s) %q, want exactly the plaintext once", len(got), got)
	}
	assertNeverPresented(t, a.IdP, "the sealed ciphertext", a.Stored)
	if calls := w.dec.calls(); len(calls) != 1 || calls[0] != a.Stored {
		t.Errorf("decrypter opened %q, want exactly tenant A's stored value once", calls)
	}
}

// 2. Plaintext rows (ensure-aocyber-sso seeds them) keep working unchanged,
// and the decrypter is not consulted for them.
func TestSSOClientSecret_PlaintextPassesThrough(t *testing.T) {
	for _, withDecrypter := range []bool{true, false} {
		t.Run(fmt.Sprintf("decrypter=%v", withDecrypter), func(t *testing.T) {
			w := newSealedWorld(t, withDecrypter)
			a := w.addTenant("tenant-a", "aocyber-plaintext-seeded-secret", false)

			assertSignedIn(t, w.login(a))

			if got := a.IdP.presented(); len(got) != 1 || got[0] != a.Plain {
				t.Errorf("IdP was shown %q, want the stored plaintext once", got)
			}
			if calls := w.dec.calls(); len(calls) != 0 {
				t.Errorf("decrypter was consulted for a plaintext secret: %d call(s)", len(calls))
			}
		})
	}
}

// 3. A sealed secret and no decrypter: fail closed, never send the ciphertext.
func TestSSOClientSecret_SealedWithoutDecrypterFailsClosed(t *testing.T) {
	w := newSealedWorld(t, false)
	a := w.addTenant("tenant-a", "tenant-a-live-oauth-secret", true)

	_, _, err := w.svc.InitiateOIDC(context.Background(), a.ID, "oidc", "json")
	if !errors.Is(err, auth.ErrSSOClientSecretUnavailable) {
		t.Errorf("InitiateOIDC err = %v, want ErrSSOClientSecretUnavailable", err)
	}

	rec := w.callback(w.stateFromAnotherReplica(a))
	assertGenericFailure(t, rec)
	assertNeverPresented(t, a.IdP, "the sealed ciphertext", a.Stored)
	if n := len(a.IdP.presented()); n != 0 {
		t.Errorf("the IdP token endpoint was called %d time(s), want none", n)
	}
}

// 4. A decrypt failure fails the same way, and the decrypter's error text is
// not passed on: platform-go cannot vouch that it carries no secret material.
func TestSSOClientSecret_DecryptFailureFailsClosed(t *testing.T) {
	cases := map[string]func(stored string) (string, error){
		"error quoting its input": func(stored string) (string, error) {
			return "", fmt.Errorf("cannot open %s", stored)
		},
		"still sealed after opening": func(stored string) (string, error) {
			return stored, nil
		},
		"empty after opening": func(string) (string, error) {
			return "", nil
		},
		"wrong key": func(stored string) (string, error) {
			other := []byte("a-different-32-byte-fixture-key!")
			enc, err := encryption.New(other, other)
			if err != nil {
				return "", err
			}
			data, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, auth.SealedClientSecretPrefix))
			if err != nil {
				return "", err
			}
			pt, err := enc.Decrypt(data)
			return string(pt), err
		},
	}
	for name, open := range cases {
		t.Run(name, func(t *testing.T) {
			w := newSealedWorld(t, true)
			w.dec.open = open
			a := w.addTenant("tenant-a", "tenant-a-live-oauth-secret", true)
			logs := captureSlog(t)

			_, _, err := w.svc.InitiateOIDC(context.Background(), a.ID, "oidc", "json")
			if !errors.Is(err, auth.ErrSSOClientSecretUnavailable) {
				t.Errorf("InitiateOIDC err = %v, want ErrSSOClientSecretUnavailable", err)
			}
			if err != nil && strings.Contains(err.Error(), a.Stored) {
				t.Errorf("SECURITY (#741): the returned error quotes the ciphertext")
			}

			rec := w.callback(w.stateFromAnotherReplica(a))
			assertGenericFailure(t, rec)
			assertNeverPresented(t, a.IdP, "the sealed ciphertext", a.Stored)
			if n := a.IdP.tokenCalls(); n != 0 {
				t.Errorf("the IdP token endpoint was called %d time(s), want none", n)
			}
			if strings.Contains(logs.String(), a.Stored) {
				t.Errorf("SECURITY (#741): a log line quotes the ciphertext")
			}
		})
	}
}

// 4b. An empty stored secret (no prefix) is not a public client: SSOService is
// a server-side confidential client, PKCE here is additive, and every writer of
// an OIDC row (eden-biz's admin API, ensure-aocyber-sso) refuses an empty
// secret. Left alone, oauth2 sends the IdP an empty Basic password and then
// retries with no secret, so the login fails closed before discovery instead.
func TestSSOClientSecret_EmptyStoredSecretFailsClosed(t *testing.T) {
	for _, withDecrypter := range []bool{true, false} {
		t.Run(fmt.Sprintf("decrypter=%v", withDecrypter), func(t *testing.T) {
			w := newSealedWorld(t, withDecrypter)
			// The fake IdP accepts any secret (requiredSecret ""), so a login
			// that gets through to /token signs in: the refusal must be ours.
			a := w.addTenant("tenant-a", "", false)
			a.IdP.email = "person@" + a.Slug + ".example"
			a.IdP.name = "Person"

			_, _, err := w.svc.InitiateOIDC(context.Background(), a.ID, "oidc", "json")
			if !errors.Is(err, auth.ErrSSOClientSecretUnavailable) {
				t.Errorf("InitiateOIDC err = %v, want ErrSSOClientSecretUnavailable", err)
			}

			// The callback path on its own: a login started while the row
			// still held a secret, finished after the secret was cleared.
			w.writeSecret(a, "row-held-a-secret-when-the-login-started")
			_, state, err := w.svc.InitiateOIDC(context.Background(), a.ID, "oidc", "json")
			if err != nil {
				t.Fatalf("InitiateOIDC with a secret stored: %v", err)
			}
			w.writeSecret(a, "")
			assertGenericFailure(t, w.callback(state))

			if n := a.IdP.tokenCalls(); n != 0 {
				t.Errorf("the IdP token endpoint was called %d time(s), want none", n)
			}
			if calls := w.dec.calls(); len(calls) != 0 {
				t.Errorf("decrypter was consulted for an empty secret: %d call(s)", len(calls))
			}
		})
	}
}

// 5. Wrong tenant: two tenants, two different sealed secrets.
func TestSSOClientSecret_WrongTenantSecretIsNeverOpenedOrSent(t *testing.T) {
	t.Run("A's login opens and sends only A's secret", func(t *testing.T) {
		w := newSealedWorld(t, true)
		a := w.addTenant("tenant-a", "tenant-a-live-oauth-secret", true)
		b := w.addTenant("tenant-b", "tenant-b-live-oauth-secret", true)

		assertSignedIn(t, w.login(a))

		for _, stored := range w.dec.calls() {
			if stored == b.Stored {
				t.Errorf("SECURITY: tenant A's login opened tenant B's secret")
			}
		}
		assertNeverPresented(t, a.IdP, "tenant B's secret", b.Plain, b.Stored)
		if n := len(b.IdP.presented()); n != 0 {
			t.Errorf("tenant B's IdP was called %d time(s) by tenant A's login", n)
		}
	})

	t.Run("B signing in first does not leak into A's login", func(t *testing.T) {
		w := newSealedWorld(t, true)
		a := w.addTenant("tenant-a", "tenant-a-live-oauth-secret", true)
		b := w.addTenant("tenant-b", "tenant-b-live-oauth-secret", true)

		assertSignedIn(t, w.login(b))
		assertSignedIn(t, w.login(a))

		if got := a.IdP.presented(); len(got) != 1 || got[0] != a.Plain {
			t.Errorf("tenant A's IdP was shown %q, want only A's plaintext", got)
		}
		if got := b.IdP.presented(); len(got) != 1 || got[0] != b.Plain {
			t.Errorf("tenant B's IdP was shown %q, want only B's plaintext", got)
		}
	})

	t.Run("a state re-pointed at B is refused and opens nothing", func(t *testing.T) {
		w := newSealedWorld(t, true)
		a := w.addTenant("tenant-a", "tenant-a-live-oauth-secret", true)
		b := w.addTenant("tenant-b", "tenant-b-live-oauth-secret", true)

		_, state, err := w.svc.InitiateOIDC(context.Background(), a.ID, "oidc", "json")
		if err != nil {
			t.Fatalf("InitiateOIDC: %v", err)
		}
		before := len(w.dec.calls())
		forged := repointState(t, state, a.ID, b.ID)

		rec := w.callback(forged)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("re-pointed state status = %d, want 400", rec.Code)
		}
		if bodyHasToken(rec.Body.Bytes()) {
			t.Errorf("a re-pointed state returned tokens")
		}
		for _, stored := range w.dec.calls()[before:] {
			if stored == b.Stored {
				t.Errorf("SECURITY: a forged state made the service open tenant B's secret")
			}
		}
		if n := len(b.IdP.presented()) + len(a.IdP.presented()); n != 0 {
			t.Errorf("a forged state reached an IdP token endpoint %d time(s)", n)
		}
	})
}

// repointState rewrites the company id inside a signed state's payload, as an
// attacker holding tenant A's state would, leaving the signature as it was.
func repointState(t *testing.T, state string, from, to uuid.UUID) string {
	t.Helper()
	parts := strings.Split(state, ".")
	if len(parts) != 3 {
		t.Fatalf("state is not a compact JWS: %d parts", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode state payload: %v", err)
	}
	if !strings.Contains(string(payload), from.String()) {
		t.Fatalf("state payload does not carry tenant A's id")
	}
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(strings.ReplaceAll(string(payload), from.String(), to.String())))
	return strings.Join(parts, ".")
}

// 6. The issue's failing input is a ROTATION: the next login after the admin
// API stores a new sealed secret must present the new one, not a client built
// from the old row and cached for the life of the process.
func TestSSOClientSecret_RotationIsPickedUpByTheNextLogin(t *testing.T) {
	w := newSealedWorld(t, true)
	a := w.addTenant("tenant-a", "tenant-a-secret-before-rotation", true)
	assertSignedIn(t, w.login(a))

	// The admin rotates the secret at the IdP and saves the new one.
	rotated := "tenant-a-secret-after-rotation"
	a.IdP.mu.Lock()
	a.IdP.requiredSecret = rotated
	a.IdP.mu.Unlock()
	w.writeSecret(a, sealLikeEdenBizAdmin(t, rotated))

	assertSignedIn(t, w.login(a))
	got := a.IdP.presented()
	if len(got) == 0 || got[len(got)-1] != rotated {
		t.Errorf("after rotation the IdP was last shown %q, want the rotated plaintext", got)
	}
}

// 7. Neither the plaintext nor the ciphertext appears in any log line or in
// any error, on the success path or on any failure path.
func TestSSOClientSecret_NeverLogged(t *testing.T) {
	logs := captureSlog(t)
	var errs []error

	// Success.
	w := newSealedWorld(t, true)
	ok := w.addTenant("tenant-ok", "ok-tenant-live-oauth-secret", true)
	assertSignedIn(t, w.login(ok))

	// The IdP rejects the secret (opened to the wrong plaintext).
	wrong := w.addTenant("tenant-wrong", "wrong-tenant-live-oauth-secret", true)
	w.dec.open = func(stored string) (string, error) {
		if stored == wrong.Stored {
			return "wrong-tenant-stale-plaintext", nil
		}
		return edenBizOpen(stored)
	}
	_, state, err := w.svc.InitiateOIDC(context.Background(), wrong.ID, "oidc", "json")
	if err != nil {
		t.Fatalf("InitiateOIDC: %v", err)
	}
	if rec := w.callback(state); rec.Code == http.StatusOK {
		t.Fatalf("a rejected secret signed in")
	}
	_, _, err = w.svc.HandleOIDCCallbackWithState(context.Background(), "fixture-code", state)
	errs = append(errs, err)

	// No decrypter.
	bare := newSealedWorld(t, false)
	closed := bare.addTenant("tenant-closed", "closed-tenant-live-oauth-secret", true)
	_, _, err = bare.svc.InitiateOIDC(context.Background(), closed.ID, "oidc", "json")
	errs = append(errs, err)
	assertGenericFailure(t, bare.callback(bare.stateFromAnotherReplica(closed)))

	// Decrypt failure that quotes its input.
	broken := newSealedWorld(t, true)
	broken.dec.open = func(stored string) (string, error) { return "", fmt.Errorf("bad %s", stored) }
	failing := broken.addTenant("tenant-broken", "broken-tenant-live-oauth-secret", true)
	_, _, err = broken.svc.InitiateOIDC(context.Background(), failing.ID, "oidc", "json")
	errs = append(errs, err)
	assertGenericFailure(t, broken.callback(broken.stateFromAnotherReplica(failing)))

	out := logs.String()
	if out == "" {
		t.Fatal("captured no log output at all; the capture is not wired")
	}
	if !strings.Contains(out, "OIDC callback failed") {
		t.Fatalf("the failure paths logged nothing recognizable; captured: %q", out)
	}
	for _, ten := range []sealedTenant{ok, wrong, closed, failing} {
		for what, s := range map[string]string{"plaintext": ten.Plain, "ciphertext": ten.Stored} {
			if strings.Contains(out, s) {
				t.Errorf("SECURITY (#741): %s's %s appears in the logs", ten.Slug, what)
			}
			for _, e := range errs {
				if e != nil && strings.Contains(e.Error(), s) {
					t.Errorf("SECURITY (#741): %s's %s appears in a returned error", ten.Slug, what)
				}
			}
		}
	}
	if strings.Contains(out, "wrong-tenant-stale-plaintext") {
		t.Errorf("SECURITY (#741): the rejected plaintext appears in the logs")
	}
}
