package auth

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	"go.uber.org/zap"
)

const testJWTSecret = "01234567890123456789012345678901"

type authDBStub struct {
	createEmailParams    query.CreateEmailUserParams
	createEmailErr       error
	saveChallengeParams  query.SaveEmailChallengeParams
	saveChallengeErr     error
	createAPITokenParams query.CreateApiTokenParams
	createAPITokenID     string
	createAPITokenErr    error
	findAPITokenOwner    string
	findAPITokenOwnerErr error
}

func (stub *authDBStub) FindProviderUser(context.Context, query.FindProviderUserParams) (query.FindProviderUserRow, error) {
	return query.FindProviderUserRow{}, nil
}

func (stub *authDBStub) CreateProviderUser(context.Context, query.CreateProviderUserParams) (string, error) {
	return "", nil
}

func (stub *authDBStub) CreateEmailUser(_ context.Context, params query.CreateEmailUserParams) (string, error) {
	stub.createEmailParams = params
	return params.UserID, stub.createEmailErr
}

func (stub *authDBStub) FindEmailCredentials(context.Context, string) (query.FindEmailCredentialsRow, error) {
	return query.FindEmailCredentialsRow{}, nil
}

func (stub *authDBStub) SaveEmailChallenge(_ context.Context, params query.SaveEmailChallengeParams) error {
	stub.saveChallengeParams = params
	return stub.saveChallengeErr
}

func (stub *authDBStub) ConsumeEmailChallenge(context.Context, query.ConsumeEmailChallengeParams) (query.ConsumeEmailChallengeRow, error) {
	return query.ConsumeEmailChallengeRow{}, nil
}

func (stub *authDBStub) SaveSession(context.Context, query.SaveSessionParams) error {
	return nil
}

func (stub *authDBStub) RotateSession(context.Context, query.RotateSessionParams) (string, error) {
	return refreshStatusInvalid, nil
}

func (stub *authDBStub) GetAccessTokenID(context.Context, query.GetAccessTokenIDParams) (string, error) {
	return "", nil
}

func (stub *authDBStub) DeleteSession(context.Context, query.DeleteSessionParams) (int64, error) {
	return 0, nil
}

func (stub *authDBStub) CreateApiToken(_ context.Context, params query.CreateApiTokenParams) (string, error) {
	stub.createAPITokenParams = params
	return stub.createAPITokenID, stub.createAPITokenErr
}

func (stub *authDBStub) GetApiToken(context.Context, query.GetApiTokenParams) (string, error) {
	return "", nil
}

func (stub *authDBStub) FindApiTokenOwner(context.Context, string) (string, error) {
	return stub.findAPITokenOwner, stub.findAPITokenOwnerErr
}

func (stub *authDBStub) DeleteApiToken(context.Context, query.DeleteApiTokenParams) (int64, error) {
	return 0, nil
}

type emailSenderStub struct {
	email   string
	purpose string
	code    string
	err     error
}

func (stub *emailSenderStub) SendConfirmationCode(_ context.Context, email, purpose, code string) error {
	stub.email = email
	stub.purpose = purpose
	stub.code = code
	return stub.err
}

func validAuthConfig() Config {
	return Config{
		JWTSecret:          testJWTSecret,
		BaseURL:            "http://api.test",
		FrontendURL:        "http://frontend.test",
		GoogleClientID:     "google-client",
		GoogleClientSecret: "google-secret",
		GithubClientID:     "github-client",
		GithubClientSecret: "github-secret",
		DefaultPicture:     "picutre1",
		DefaultPicturePath: "assets/picutre1.png",
	}
}

func newAuthServiceForTest(db DbHandler, email EmailSender) (*authService, *pkg.UserStore, *pkg.RolesStore, *pkg.TypesStore) {
	users := pkg.NewUserStore()
	roles := pkg.NewRolesStore()
	types := pkg.NewTypesStore()
	service := NewAuthService(db, email, users, roles, types, []string{"user"}, []string{"warning"}, validAuthConfig())
	return service.(*authService), users, roles, types
}

// TestAuthServiceProviderURL verifies that a documented OAuth state and callback produce a provider authorization URL instead of triggering trusted-input validation.
func TestAuthServiceProviderURL(t *testing.T) {
	previousProviders := pkg.ProviderStore
	pkg.ProviderStore = map[string]struct{}{ProviderGoogle: {}, ProviderGithub: {}}
	t.Cleanup(func() { pkg.ProviderStore = previousProviders })

	service, _, _, _ := newAuthServiceForTest(&authDBStub{}, &emailSenderStub{})
	state := strings.Repeat("a", oauthStateLength)
	providerURL, err := service.ProviderURL(ProviderGoogle, state, "http://api.test/auth/google/callback")
	if err != nil {
		t.Fatalf("ProviderURL() error = %v", err)
	}
	parsed, err := url.Parse(providerURL)
	if err != nil {
		t.Fatalf("parse ProviderURL() result: %v", err)
	}
	if parsed.Host != "accounts.google.com" || parsed.Query().Get("state") != state {
		t.Fatalf("ProviderURL() = %q; want Google authorization URL with supplied state", providerURL)
	}
}

// TestAuthServiceSignUpWithEmail verifies normalized persistence and delivery of a scoped four-digit challenge.
func TestAuthServiceSignUpWithEmail(t *testing.T) {
	db := &authDBStub{}
	email := &emailSenderStub{}
	service, _, _, _ := newAuthServiceForTest(db, email)

	err := service.SignUpWithEmail(context.Background(), zap.NewNop(), emailSignUpReq{
		Name:     "Reader",
		Email:    "  Reader@Example.COM  ",
		Password: "correct horse battery staple",
	})
	if err != nil {
		t.Fatalf("SignUpWithEmail() error = %v", err)
	}
	if db.createEmailParams.Email != "reader@example.com" {
		t.Fatalf("persisted email = %q; want %q", db.createEmailParams.Email, "reader@example.com")
	}
	if db.createEmailParams.Name != "Reader" || db.createEmailParams.UserID == "" || db.createEmailParams.PasswordHash == nil {
		t.Fatalf("persisted signup = %#v; want complete credentials", db.createEmailParams)
	}
	if db.saveChallengeParams.Email != "reader@example.com" || db.saveChallengeParams.UserID != db.createEmailParams.UserID {
		t.Fatalf("saved challenge = %#v; want normalized email and created user", db.saveChallengeParams)
	}
	if email.email != "reader@example.com" || email.purpose != db.saveChallengeParams.Purpose {
		t.Fatalf("sent challenge = (%q, %q); want persisted email and purpose", email.email, email.purpose)
	}
	code, err := strconv.Atoi(email.code)
	if err != nil || code < 1000 || code > 9999 {
		t.Fatalf("sent confirmation code = %q; want four decimal digits", email.code)
	}
	if db.saveChallengeParams.CodeHash == "" || db.saveChallengeParams.CodeHash == email.code {
		t.Fatal("stored challenge must contain a non-plaintext code hash")
	}
}

// TestAuthServiceAPIToken verifies issuance, persistence, signature validation, and membership caching.
func TestAuthServiceAPIToken(t *testing.T) {
	const userID = "00112233445566778899aabbccddeeff"
	const tokenID = "123e4567-e89b-42d3-a456-426614174000"
	db := &authDBStub{createAPITokenID: tokenID, findAPITokenOwner: userID}
	service, users, roles, types := newAuthServiceForTest(db, &emailSenderStub{})
	users.Insert(userID)

	keyID, token, err := service.NewApiToken(context.Background(), zap.NewNop(), userID, "Production key")
	if err != nil {
		t.Fatalf("NewApiToken() error = %v", err)
	}
	if keyID != defaultAuthPrefix+tokenID {
		t.Fatalf("NewApiToken() key ID = %q; want %q", keyID, defaultAuthPrefix+tokenID)
	}
	if db.createAPITokenParams.UserID != userID || db.createAPITokenParams.Title != "Production key" || db.createAPITokenParams.Token != token {
		t.Fatalf("CreateApiToken() params = %#v; want issued token persisted for owner", db.createAPITokenParams)
	}

	owner, err := service.AuthenticateAPI(context.Background(), zap.NewNop(), token)
	if err != nil {
		t.Fatalf("AuthenticateAPI() error = %v", err)
	}
	if owner != userID {
		t.Fatalf("AuthenticateAPI() owner = %q; want %q", owner, userID)
	}
	if !users.Contains(userID) || !roles.Contains(userID, "user") || !types.Contains(userID, "warning") {
		t.Fatal("successful API authentication did not cache default memberships")
	}
}

// TestAuthServiceAuthenticateAPIClassifiesFailures verifies absent tokens and storage failures remain unauthorized or database errors.
func TestAuthServiceAuthenticateAPIClassifiesFailures(t *testing.T) {
	storageErr := errors.New("database unavailable")
	tests := []struct {
		name    string
		token   string
		dbErr   error
		wantErr error
	}{
		{name: "malformed token", token: "not-a-token", wantErr: ErrUnauthorized},
		{name: "storage failure", token: stringsOfLength("sk_a.a.a", minAccessTokenLength), dbErr: storageErr, wantErr: ErrDb},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			db := &authDBStub{findAPITokenOwnerErr: test.dbErr}
			service, _, _, _ := newAuthServiceForTest(db, &emailSenderStub{})
			_, err := service.AuthenticateAPI(context.Background(), zap.NewNop(), test.token)
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("AuthenticateAPI() error = %v; want error matching %v", err, test.wantErr)
			}
		})
	}
}

func stringsOfLength(seed string, length int) string {
	for len(seed) < length {
		seed += "a"
	}
	return seed[:length]
}
