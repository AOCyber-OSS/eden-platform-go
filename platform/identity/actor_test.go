package identity

import (
	"errors"
	"slices"
	"testing"
)

// These tests pin the act (actor) claim.
//
// A context carrying act says "this subject, acted on by that actor": an
// administrator acting as a user, where authorization follows the user and the
// audit record names the administrator. The danger is a consumer that has not
// learned the claim reading such a context as the subject acting alone, so the
// claim travels at its own schema version and every consumer that has not opted
// in refuses it on that version. The tests below assert both halves: the rules
// an opted-in consumer applies, and the refusal everyone else gets for free.

// actingAdmin is the actor in every act context below. It differs from the
// subject validInput and contextFor name, on purpose.
const actingAdmin = "admin-0001"

// actorContext is a complete, currently valid act context: the shape the
// refusal cases degrade one field at a time.
func actorContext() *Claims {
	c := contextFor(testIssuer, ActorVersion)
	c.Act = &Actor{Subject: actingAdmin}
	return c
}

// optedIn is the accepted set of a consumer that has learned the act claim.
func optedIn() VersionSet {
	return NewVersionSet(Version, ActorVersion)
}

func TestActor175_ValidateRules(t *testing.T) {
	t.Run("a valid act context validates for a consumer that opted in", func(t *testing.T) {
		if err := actorContext().Validate(optedIn()); err != nil {
			t.Fatalf("Validate(act context, {%d, %d}) = %v, want nil", Version, ActorVersion, err)
		}
	})

	refused := []struct {
		name     string
		adjust   func(*Claims)
		accepted VersionSet
		want     error
	}{
		{
			// The version is what makes an older consumer refuse the claim. An
			// act claim at an older version reaches exactly the consumers that
			// would read it as the subject acting alone.
			name:     "act at ctx_ver 1",
			adjust:   func(c *Claims) { c.CtxVer = Version },
			accepted: optedIn(),
			want:     ErrActorVersion,
		},
		{
			name:     "act at ctx_ver 2, for a consumer that also accepts 2",
			adjust:   func(c *Claims) { c.CtxVer = 2 },
			accepted: NewVersionSet(Version, 2, ActorVersion),
			want:     ErrActorVersion,
		},
		{
			// The reverse disagreement: the version promises an actor and none
			// is named, so the context cannot say who is really acting.
			name:     "ActorVersion without act",
			adjust:   func(c *Claims) { c.Act = nil },
			accepted: optedIn(),
			want:     ErrActorVersion,
		},
		{
			name:     "an actor with no subject",
			adjust:   func(c *Claims) { c.Act.Subject = "" },
			accepted: optedIn(),
			want:     ErrMissingActorSubject,
		},
		{
			name:     "an actor equal to the subject",
			adjust:   func(c *Claims) { c.Act.Subject = c.Subject },
			accepted: optedIn(),
			want:     ErrSelfActor,
		},
		{
			// RFC 8693 allows a chain; this package accepts one hop only.
			name:     "a nested actor",
			adjust:   func(c *Claims) { c.Act.Act = &Actor{Subject: "admin-0002"} },
			accepted: optedIn(),
			want:     ErrActorChain,
		},
		{
			// The actor rules never relax the tenant rule: an act context with
			// no tenant is refused like any other, never read as cross-tenant.
			name:     "an act context with no tenant (cross-tenant guard)",
			adjust:   func(c *Claims) { c.Tenant = "" },
			accepted: optedIn(),
			want:     ErrMissingTenant,
		},
		{
			// The planner default: a consumer that has not opted in refuses a
			// perfectly valid act context on its version, so no service that
			// predates the claim can mistake it for the target's own context,
			// in its own tenant or any other.
			name:     "the default set refuses a valid act context",
			adjust:   func(*Claims) {},
			accepted: DefaultVersionSet(),
			want:     ErrUnsupportedVersion,
		},
		{
			name:     "a consumer accepting {1, 2} refuses a valid act context",
			adjust:   func(*Claims) {},
			accepted: NewVersionSet(Version, 2),
			want:     ErrUnsupportedVersion,
		},
	}
	for _, tc := range refused {
		t.Run("refused: "+tc.name, func(t *testing.T) {
			c := actorContext()
			tc.adjust(c)

			err := c.Validate(tc.accepted)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Validate = %v, want errors.Is(err, %v)", err, tc.want)
			}
		})
	}

	t.Run("DefaultVersionSet does not accept ActorVersion", func(t *testing.T) {
		if DefaultVersionSet().Accepts(ActorVersion) {
			t.Fatalf("DefaultVersionSet() = %v accepts %d; a consumer must opt in to act contexts explicitly",
				DefaultVersionSet().Versions(), ActorVersion)
		}
	})

	t.Run("ActorVersion is above every version emitted without an actor", func(t *testing.T) {
		// 1 is this package's Version and 2 is AOID's; reusing either would let
		// a consumer that accepts it read an act context as an ordinary one.
		if ActorVersion != 3 {
			t.Fatalf("ActorVersion = %d, want 3 (reserved across the platform)", ActorVersion)
		}
	})
}

func TestActor175_MintAndVerify(t *testing.T) {
	fixture := newIssuerFixture(t, testIssuer, testKeyID)
	minter, err := NewMinter(fixture.signer, fixture.kid, fixture.issuer)
	if err != nil {
		t.Fatalf("NewMinter returned error: %v", err)
	}

	in := validInput()
	in.Actor = actingAdmin
	token := mustMint(t, minter, in)

	t.Run("the minted context carries act {sub} at ActorVersion", func(t *testing.T) {
		claims := payload(t, token)

		act, ok := claims["act"].(map[string]any)
		if !ok {
			t.Fatalf("act claim = %#v, want a JSON object; present keys: %v", claims["act"], sortedKeys(claims))
		}
		if got := sortedKeys(act); !slices.Equal(got, []string{"sub"}) {
			t.Errorf("act keys = %v, want exactly [sub] (no nested act from the minter)", got)
		}
		if got := act["sub"]; got != actingAdmin {
			t.Errorf("act.sub = %v, want %q", got, actingAdmin)
		}
		if got := numberClaim(t, claims, "ctx_ver"); got != ActorVersion {
			t.Errorf("ctx_ver = %v, want %d (ActorVersion)", got, ActorVersion)
		}
		if got := stringClaim(t, claims, "sub"); got != in.Subject {
			t.Errorf("sub = %q, want %q: the subject is the principal acted on, never the actor", got, in.Subject)
		}
		if got := stringClaim(t, claims, "tnt"); got != in.Tenant {
			t.Errorf("tnt = %q, want %q", got, in.Tenant)
		}
	})

	t.Run("an actor equal to the subject is refused and nothing is minted", func(t *testing.T) {
		self := validInput()
		self.Actor = self.Subject

		got, err := minter.Mint(self)
		if !errors.Is(err, ErrSelfActor) {
			t.Fatalf("Mint(actor == subject) error = %v, want errors.Is(err, ErrSelfActor)", err)
		}
		if got != "" {
			t.Errorf("Mint(actor == subject) returned a token alongside its error: %q", got)
		}
	})

	t.Run("a verifier with the default versions refuses it on its version", func(t *testing.T) {
		var cause error
		v := newTestVerifier(t, trustedSet(fixture), WithRejectionLogger(func(err error) { cause = err }))

		// wantRejected asserts the opaque ErrInvalidContext; the reason is read
		// from the rejection logger, where the verifier reports it.
		_ = wantRejected(t, v, token, "an act context, default versions")
		if !errors.Is(cause, ErrUnsupportedVersion) {
			t.Errorf("rejection cause = %v, want errors.Is(cause, ErrUnsupportedVersion)", cause)
		}
	})

	t.Run("a verifier that opted in returns the actor", func(t *testing.T) {
		v := newTestVerifier(t, trustedSet(fixture), WithAcceptedVersions(optedIn()))

		got := wantAccepted(t, v, token, "an act context, opted-in versions")
		if got.Act == nil {
			t.Fatal("verified claims carry no Act, want the actor")
		}
		if got.Act.Subject != actingAdmin {
			t.Errorf("Act.Subject = %q, want %q", got.Act.Subject, actingAdmin)
		}
		if got.Subject != in.Subject {
			t.Errorf("Subject = %q, want %q", got.Subject, in.Subject)
		}
		if got.CtxVer != ActorVersion {
			t.Errorf("CtxVer = %d, want %d", got.CtxVer, ActorVersion)
		}
	})

	t.Run("an ordinary context still verifies for a verifier that opted in", func(t *testing.T) {
		v := newTestVerifier(t, trustedSet(fixture), WithAcceptedVersions(optedIn()))

		got := wantAccepted(t, v, mustMint(t, minter, validInput()), "an ordinary context, opted-in versions")
		if got.Act != nil {
			t.Errorf("Act = %+v on a context minted without an actor, want nil", got.Act)
		}
		if got.CtxVer != Version {
			t.Errorf("CtxVer = %d, want %d", got.CtxVer, Version)
		}
	})

	t.Run("Issuer.Issue never sets an actor", func(t *testing.T) {
		// Authenticating a credential establishes one principal. A context that
		// names a second one is minted on purpose, never by Issue.
		h := newHarness(t, defaultHarnessConfig())

		issued, err := h.issuer.Issue(issueCtx(), aCredential())
		if err != nil {
			t.Fatalf("Issue returned error: %v", err)
		}
		claims := payload(t, issued)
		if act, ok := claims["act"]; ok {
			t.Errorf("Issue minted act = %v, want no act claim", act)
		}
		if got := numberClaim(t, claims, "ctx_ver"); got != Version {
			t.Errorf("Issue ctx_ver = %v, want %d", got, Version)
		}
	})
}

func TestActor175_NoActorBytesUnchanged(t *testing.T) {
	// The wire keys of v0.3.1, written out rather than read from wireKeys so this
	// pins the released contract and not whatever the claims test currently says.
	v031 := []string{"aal", "ctx_ver", "ent", "exp", "iat", "iss", "jti", "sub", "tnt", "tok_ref"}
	withoutJTI := slices.DeleteFunc(slices.Clone(v031), func(k string) bool { return k == "jti" })

	minter, _ := newTestMinter(t)

	t.Run("minted with a token id", func(t *testing.T) {
		got := sortedKeys(payload(t, mustMint(t, minter, validInput())))
		if !slices.Equal(got, v031) {
			t.Errorf("wire keys = %v, want exactly %v (v0.3.1): a context without an actor must not change", got, v031)
		}
	})

	t.Run("minted without a token id", func(t *testing.T) {
		in := validInput()
		in.TokenID = ""

		got := sortedKeys(payload(t, mustMint(t, minter, in)))
		if !slices.Equal(got, withoutJTI) {
			t.Errorf("wire keys = %v, want exactly %v (v0.3.1, jti omitted when unset)", got, withoutJTI)
		}
	})

	t.Run("a Claims value with no actor marshals no act key", func(t *testing.T) {
		decoded := marshalToMap(t, fullyPopulatedClaims())
		if act, ok := decoded["act"]; ok {
			t.Errorf("act = %v on a context with no actor, want the key absent (omitempty)", act)
		}
	})
}
