package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	mrand "math/rand"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	emailpkg "github.com/bgdimetrius/Notimux/pkg/email"
	"github.com/bytedance/sonic"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"golang.org/x/crypto/argon2"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/github"
	"golang.org/x/oauth2/google"
)

const (
	accessTokenTTL           = 15 * time.Minute
	refreshTokenTTL          = 7 * 24 * time.Hour
	absoluteSessionTTL       = 30 * 24 * time.Hour
	refreshReuseGraceTTL     = 15 * time.Second
	confirmationTTL          = 10 * time.Minute
	tokenIssuer              = "notimux_api"
	tokenAudience            = "notimux_clients"
	maxProviderBody          = 1 << 20
	minJWTSecretLength       = 32
	maxJWTSecretLength       = 4096
	maxOAuthCredentialLength = 4096
	maxURLLength             = 2048
	maxEmailLength           = 320
	maxNameCharacters        = 100
	maxNameBytes             = maxNameCharacters * utf8.UTFMax
	maxAPIKeyTitleCharacters = 100
	maxAPIKeyTitleBytes      = maxAPIKeyTitleCharacters * utf8.UTFMax
	minPasswordLength        = 8
	maxPasswordLength        = 128
	maxProviderUserIDLength  = 320
	maxUserIDLength          = 128
	maxPictureLength         = 2048
	minOAuthCodeLength       = 1
	maxOAuthCodeLength       = 2048
	oauthStateLength         = 64
	refreshTokenLength       = 64
	minAccessTokenLength     = 80
	maxAccessTokenLength     = 4096
	confirmationCodeDevider  = 1000
	maxChallengeAttempts     = 5
	userIDLength             = 32
	sessionIDLength          = 32
	accessTokenIDLength      = 32
	refreshStatusRotated     = "rotated"
	refreshStatusReused      = "reused"
	refreshStatusStale       = "stale"
	refreshStatusInvalid     = "invalid"
)

func hasLength(value string, minimum, maximum int) bool {
	return len(value) >= minimum && len(value) <= maximum
}

func isLowerHex(value string, size int) bool {
	if len(value) != size {
		return false
	}
	for i := 0; i < len(value); i++ {
		if (value[i] < '0' || value[i] > '9') && (value[i] < 'a' || value[i] > 'f') {
			return false
		}
	}
	return true
}

func isVisibleASCII(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < 0x21 || value[i] > 0x7e {
			return false
		}
	}
	return true
}

func isTokenCharacter(value byte) bool {
	return value >= 'a' && value <= 'z' ||
		value >= 'A' && value <= 'Z' ||
		value >= '0' && value <= '9' ||
		value == '-' || value == '_'
}

func normalizeEmail(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if !hasLength(value, 3, maxEmailLength) {
		return ""
	}
	address, err := mail.ParseAddress(value)
	if err != nil || address.Address != value {
		return ""
	}
	return value
}

func validateOAuthProvider(provider string) error {
	_, exists := pkg.ProviderStore[provider]
	if !exists {
		return ErrProviderUnsupported
	}
	return nil
}

func validateAccessToken(accessTokenS string) error {
	token := &accessToken{}
	token.cfg.minAuthTokenLength = minAccessTokenLength
	token.cfg.maxAuthTokenLength = maxAccessTokenLength
	return token.Validate(accessTokenS)
}

func validateAPIToken(apiToken string) error {
	token := &authToken{}
	token.cfg.minAuthTokenLength = minAccessTokenLength
	token.cfg.maxAuthTokenLength = maxAccessTokenLength
	return token.Validate(apiToken)
}

func validateRefreshToken(refreshToken string) error {
	if !isLowerHex(refreshToken, refreshTokenLength) {
		return ErrInvalidInput
	}
	return nil
}

func validateName(name string) error {
	if !utf8.ValidString(name) || len(name) == 0 || len(name) > maxNameBytes || strings.TrimSpace(name) != name {
		return ErrInvalidInput
	}
	count := 0
	for _, character := range name {
		if unicode.IsControl(character) {
			return ErrInvalidInput
		}
		count++
		if count > maxNameCharacters {
			return ErrInvalidInput
		}
	}
	return nil
}

func validateApiKeyTitle(title string) error {
	if !utf8.ValidString(title) || len(title) == 0 || len(title) > maxAPIKeyTitleBytes || strings.TrimSpace(title) != title {
		return ErrInvalidInput
	}
	count := 0
	for _, character := range title {
		if unicode.IsControl(character) {
			return ErrInvalidInput
		}
		count++
		if count > maxAPIKeyTitleCharacters {
			return ErrInvalidInput
		}
	}
	return nil
}

func (req emailSignUpReq) validate() error {
	if validateName(req.Name) != nil || normalizeEmail(req.Email) == "" {
		return ErrInvalidInput
	}
	if !hasLength(req.Password, minPasswordLength, maxPasswordLength) {
		return ErrInvalidInput
	}
	return nil
}

func (req emailLoginReq) validate() error {
	if normalizeEmail(req.Email) == "" || !hasLength(req.Password, minPasswordLength, maxPasswordLength) {
		return ErrInvalidInput
	}
	return nil
}

func (req emailCodeReq) validate() error {
	if normalizeEmail(req.Email) == "" ||
		req.Code < confirmationCodeDevider ||
		req.Code >= confirmationCodeDevider*10 {
		return ErrInvalidInput
	}
	return nil
}

func getOAuthConfig(cfg *Config, provider, redirectURL string) (oauth2.Config, error) {
	switch provider {
	case ProviderGoogle:
		return oauth2.Config{
			ClientID:     cfg.GoogleClientID,
			ClientSecret: cfg.GoogleClientSecret,
			RedirectURL:  redirectURL,
			Scopes: []string{
				"https://www.googleapis.com/auth/userinfo.email",
				"https://www.googleapis.com/auth/userinfo.profile",
			},
			Endpoint: google.Endpoint,
		}, nil
	case ProviderGithub:
		return oauth2.Config{
			ClientID:     cfg.GithubClientID,
			ClientSecret: cfg.GithubClientSecret,
			RedirectURL:  redirectURL,
			Scopes:       []string{"read:user", "user:email"},
			Endpoint:     github.Endpoint,
		}, nil
	default:
		return oauth2.Config{}, ErrProviderUnsupported
	}
}

func getProviderJSON(ctx context.Context, client *http.Client, endpoint string, target any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("provider returned status %d", resp.StatusCode)
	}
	return sonic.ConfigDefault.NewDecoder(resp.Body).Decode(target)
}

func (as *authService) fetchProviderUser(ctx context.Context, client *http.Client, provider string) (*query.CreateProviderUserParams, error) {
	switch provider {
	case ProviderGoogle:
		var data struct {
			ID            string `json:"id"`
			Email         string `json:"email"`
			VerifiedEmail bool   `json:"verified_email"`
			Name          string `json:"name"`
			Picture       string `json:"picture"`
		}
		err := getProviderJSON(ctx, client, as.cfg.GoogleUserInfoURL, &data)
		if err != nil {
			return nil, err
		}
		if !data.VerifiedEmail {
			return nil, ErrUnauthorized
		}
		email := normalizeEmail(data.Email)
		name := strings.TrimSpace(data.Name)
		if name == "" {
			name = email
		}
		return &query.CreateProviderUserParams{
			Email:          email,
			Name:           name,
			Picture:        data.Picture,
			Provider:       ProviderGoogle,
			ProviderUserID: data.ID,
		}, nil

	case ProviderGithub:
		var data struct {
			ID        int64  `json:"id"`
			Email     string `json:"email"`
			Login     string `json:"login"`
			Name      string `json:"name"`
			AvatarURL string `json:"avatar_url"`
		}
		err := getProviderJSON(ctx, client, as.cfg.GithubUserInfoURL, &data)
		if err != nil {
			return nil, err
		}
		if data.ID <= 0 {
			return nil, ErrUnauthorized
		}

		email := normalizeEmail(data.Email)
		if email == "" {
			var emails []struct {
				Email    string `json:"email"`
				Primary  bool   `json:"primary"`
				Verified bool   `json:"verified"`
			}
			err = getProviderJSON(ctx, client, as.cfg.GithubEmailsURL, &emails)
			if err != nil {
				return nil, err
			}
			for i := range emails {
				if emails[i].Primary && emails[i].Verified {
					email = normalizeEmail(emails[i].Email)
					break
				}
			}
		}
		name := strings.TrimSpace(data.Name)
		if name == "" {
			name = strings.TrimSpace(data.Login)
		}
		return &query.CreateProviderUserParams{
			Email:          email,
			Name:           name,
			Picture:        data.AvatarURL,
			Provider:       ProviderGithub,
			ProviderUserID: strconv.FormatInt(data.ID, 10),
		}, nil
	default:
		return nil, ErrProviderUnsupported
	}
}

func generatePasswordHash(password string) (string, error) {
	salt := make([]byte, 16)
	_, err := rand.Read(salt)
	if err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, 1, 64*1024, 4, 32)
	return hex.EncodeToString(hash) + "$" + hex.EncodeToString(salt), nil
}

func verifyPassword(stored, provided string) error {
	parts := strings.SplitN(stored, "$", 2)
	if len(parts) != 2 {
		return ErrUnauthorized
	}
	hash, err := hex.DecodeString(parts[0])
	if err != nil || len(hash) != 32 {
		return ErrUnauthorized
	}
	salt, err := hex.DecodeString(parts[1])
	if err != nil || len(salt) != 16 {
		return ErrUnauthorized
	}
	computed := argon2.IDKey([]byte(provided), salt, 1, 64*1024, 4, 32)
	if subtle.ConstantTimeCompare(hash, computed) != 1 {
		return ErrUnauthorized
	}
	return nil
}

func randomHex(size int) (string, error) {
	value := make([]byte, size)
	_, err := rand.Read(value)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

func hashToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

func hasAudience(audiences jwt.ClaimStrings, expected string) bool {
	for i := range audiences {
		if audiences[i] == expected {
			return true
		}
	}
	return false
}

func (as *authService) hashCode(email, purpose string, code int) string {
	hash := hmac.New(sha256.New, as.secret)
	// NUL separators make the tuple unambiguous and bind a code to its purpose.
	_, _ = hash.Write([]byte(email))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write([]byte(purpose))
	_, _ = hash.Write([]byte{0})
	_, _ = fmt.Fprintf(hash, "%d", code)
	return hex.EncodeToString(hash.Sum(nil))
}

func (as *authService) decodeAccessToken(log *zap.Logger, value string, validateTime bool) (*accessClaims, error) {
	expiresIn := accessTokenTTL
	token := &accessToken{
		issuer:               tokenIssuer,
		audience:             tokenAudience,
		expiresIn:            &expiresIn,
		secret:               as.secret,
		skipClaimsValidation: !validateTime,
	}
	token.cfg.idLength = accessTokenIDLength
	token.cfg.subjectLength = userIDLength
	token.cfg.sessionIDLength = sessionIDLength
	token.cfg.minAuthTokenLength = minAccessTokenLength
	token.cfg.maxAuthTokenLength = maxAccessTokenLength

	decodedClaims, err := token.Decode(value)
	if err != nil {
		log.Warn("unable to decode access token", zap.Error(err))
		return nil, err
	}

	accessClaims, ok := decodedClaims.(*accessClaims)
	if !ok {
		return nil, ErrUnauthorized
	}
	return accessClaims, nil
}

func (as *authService) generatePair(log *zap.Logger, userID, sessionID string) (tokenPair, string, error) {
	expiresIn := accessTokenTTL
	acct := &accessToken{
		issuer:    tokenIssuer,
		audience:  tokenAudience,
		subject:   userID,
		expiresIn: &expiresIn,
		secret:    as.secret,
		claims: accessClaims{
			SessionID: sessionID,
		},
	}
	acct.cfg.idLength = accessTokenIDLength
	acct.cfg.subjectLength = userIDLength
	acct.cfg.sessionIDLength = sessionIDLength
	acct.cfg.minAuthTokenLength = minAccessTokenLength
	acct.cfg.maxAuthTokenLength = maxAccessTokenLength

	accessToken, err := acct.Issue()
	if err != nil {
		return tokenPair{}, "", err
	}
	refreshToken, err := randomHex(32)
	if err != nil {
		return tokenPair{}, "", err
	}
	return tokenPair{AccessToken: accessToken, RefreshToken: refreshToken}, acct.id, nil
}

func (as *authService) startSession(ctx context.Context, log *zap.Logger, userID string) (tokenPair, error) {
	sessionID, err := randomHex(sessionIDLength / 2)
	if err != nil {
		return tokenPair{}, err
	}
	pair, accessTokenID, err := as.generatePair(log, userID, sessionID)
	if err != nil {
		return tokenPair{}, err
	}
	now := time.Now()
	err = as.db.SaveSession(ctx, query.SaveSessionParams{
		SessionID:         sessionID,
		UserID:            userID,
		RefreshHash:       hashToken(pair.RefreshToken),
		AccessTokenID:     accessTokenID,
		ExpiresAt:         now.Add(refreshTokenTTL),
		AbsoluteExpiresAt: now.Add(absoluteSessionTTL),
	})
	if err != nil {
		return tokenPair{}, errors.Join(ErrDb, err)
	}
	as.cacheUser(userID)
	return pair, nil
}

func (as *authService) cacheUser(userID string) {
	as.userStore.Insert(userID)
	as.roles.Add(userID, as.defaultRoles)
	as.types.Add(userID, as.defaultTypes)
}

func (as *authService) sendCode(ctx context.Context, userID, email, purpose string) error {
	var value [4]byte
	_, err := rand.Read(value[:])
	if err != nil {
		return err
	}
	code := mrand.Intn(9000) + 1000

	err = as.db.SaveEmailChallenge(ctx, query.SaveEmailChallengeParams{
		Email:       email,
		Purpose:     purpose,
		UserID:      userID,
		CodeHash:    as.hashCode(email, purpose, code),
		ExpiresAt:   time.Now().Add(confirmationTTL),
		MaxAttempts: maxChallengeAttempts,
	})
	if err != nil {
		return errors.Join(ErrDb, err)
	}
	return as.email.SendConfirmationCode(ctx, email, purpose, strconv.Itoa(code))
}

// ProviderURL returns the authorization URL for a supported provider.
func (as *authService) ProviderURL(provider, state, redirectURL string) (string, error) {
	pkg.IsError(validateOAuthProvider(provider), "provider param is invalid")
	pkg.IsFalse(isLowerHex(state, oauthStateLength), "state param is invalid")
	pkg.IsFalse(hasLength(redirectURL, 1, maxURLLength) && isHTTPURL(redirectURL), "redirectURL param is invalid")

	cfg, err := getOAuthConfig(&as.cfg, provider, redirectURL)
	if err != nil {
		return "", err
	}
	return cfg.AuthCodeURL(state, oauth2.AccessTypeOffline), nil
}

// LoginViaProvider exchanges code, obtains a verified provider identity, and starts a session.
func (as *authService) LoginViaProvider(ctx context.Context, log *zap.Logger, provider, code, redirectURL string) (tokenPair, error) {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsError(validateOAuthProvider(provider), "provider param is invalid")
	pkg.IsFalse(hasLength(code, minOAuthCodeLength, maxOAuthCodeLength) && isVisibleASCII(code), "code param is invalid")
	pkg.IsFalse(hasLength(redirectURL, 1, maxURLLength) && isHTTPURL(redirectURL), "redirectURL param is invalid")
	log.Debug("logging in user with provider", zap.String("provider", provider))

	cfg, err := getOAuthConfig(&as.cfg, provider, redirectURL)
	if err != nil {
		return tokenPair{}, err
	}
	token, err := cfg.Exchange(ctx, code)
	if err != nil {
		log.Warn("unable to exchange provider code", zap.String("provider", provider), zap.Error(err))
		return tokenPair{}, ErrUnauthorized
	}
	user, err := as.fetchProviderUser(ctx, cfg.Client(ctx, token), provider)
	if err != nil {
		if errors.Is(err, ErrUnauthorized) {
			log.Warn("provider user rejected", zap.String("provider", provider), zap.Error(err))
		} else {
			log.Error("unable to fetch provider user", zap.String("provider", provider), zap.Error(err))
		}
		return tokenPair{}, err
	}

	stored, err := as.db.FindProviderUser(ctx, query.FindProviderUserParams{
		Provider:       provider,
		ProviderUserID: user.ProviderUserID,
	})
	if err == nil {
		return as.startSession(ctx, log, stored.ID)
	}

	if !errors.Is(err, sql.ErrNoRows) {
		return tokenPair{}, errors.Join(ErrDb, err)
	}
	user.UserID, err = randomHex(16)
	if err != nil {
		return tokenPair{}, err
	}
	user.Picture = as.cfg.DefaultPicture
	user.PicturePath = as.cfg.DefaultPicturePath
	createdID, err := as.db.CreateProviderUser(ctx, *user)
	if err != nil {
		return tokenPair{}, errors.Join(ErrDb, err)
	}
	if createdID != user.UserID {
		return tokenPair{}, ErrDb
	}
	return as.startSession(ctx, log, createdID)
}

// SignUpWithEmail requires non-nil ctx and log. req.Name must be trimmed, valid
// UTF-8, control-free, 1 through 100 runes, and at most 400 bytes; req.Email must
// normalize to a valid 3-through-320-byte address; req.Password must contain 8
// through 128 bytes. Invalid trusted arguments panic.
func (as *authService) SignUpWithEmail(ctx context.Context, log *zap.Logger, req emailSignUpReq) error {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsError(req.validate(), "req param is invalid")
	log.Debug("signing up user with email")

	email := normalizeEmail(req.Email)
	passwordHash, err := generatePasswordHash(req.Password)
	if err != nil {
		log.Error("unable to hash password", zap.Error(err))
		return err
	}
	userID, err := randomHex(16)
	if err != nil {
		return err
	}
	createdID, err := as.db.CreateEmailUser(ctx, query.CreateEmailUserParams{
		UserID:       userID,
		Email:        email,
		Name:         req.Name,
		Picture:      as.cfg.DefaultPicture,
		PicturePath:  as.cfg.DefaultPicturePath,
		PasswordHash: &passwordHash,
	})
	if err != nil {
		stored, findErr := as.db.FindEmailCredentials(ctx, email)
		if findErr != nil {
			return errors.Join(ErrDb, err, findErr)
		}
		if stored.EmailVerified {
			return nil
		}
		createdID = stored.ID
	} else if createdID != userID {
		return ErrDb
	}
	return as.sendCode(ctx, createdID, email, emailpkg.PurposeSignUp)
}

// ConfirmEmailSignUp requires non-nil ctx and log, an email that normalizes to a
// valid 3-through-320-byte address, and a code from 1000 through 9999; violations panic.
func (as *authService) ConfirmEmailSignUp(ctx context.Context, log *zap.Logger, req emailCodeReq) (tokenPair, error) {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsError(req.validate(), "req param is invalid")
	log.Debug("confirming email signup")

	email := normalizeEmail(req.Email)
	result, err := as.db.ConsumeEmailChallenge(ctx, query.ConsumeEmailChallengeParams{
		Email:    email,
		Purpose:  emailpkg.PurposeSignUp,
		CodeHash: as.hashCode(email, emailpkg.PurposeSignUp, req.Code),
		NowAt:    time.Now(),
	})
	if err != nil {
		return tokenPair{}, errors.Join(ErrDb, err)
	}
	if !result.Consumed {
		return tokenPair{}, ErrInvalidCode
	}

	return as.startSession(ctx, log, result.UserID)
}

// LoginWithEmail requires non-nil ctx and log, an email that normalizes to a valid
// 3-through-320-byte address, and a password of 8 through 128 bytes; violations panic.
func (as *authService) LoginWithEmail(ctx context.Context, log *zap.Logger, req emailLoginReq) (tokenPair, error) {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsError(req.validate(), "req param is invalid")
	log.Debug("logging in user with email")

	user, err := as.db.FindEmailCredentials(ctx, normalizeEmail(req.Email))
	if errors.Is(err, sql.ErrNoRows) {
		// Preserve a similar password-hashing cost for unknown accounts so login
		// timing does not become a practical email-enumeration signal.
		argon2.IDKey([]byte(req.Password), make([]byte, 16), 1, 64*1024, 4, 32)
		return tokenPair{}, ErrUnauthorized
	}
	if err != nil {
		return tokenPair{}, errors.Join(ErrDb, err)
	}
	if !user.EmailVerified {
		return tokenPair{}, ErrEmailNotVerified
	}
	err = verifyPassword(user.PasswordHash, req.Password)
	if err != nil {
		log.Warn("email credentials rejected", zap.Error(err))
		return tokenPair{}, ErrUnauthorized
	}
	return as.startSession(ctx, log, user.ID)
}

// Refresh requires non-nil ctx and log, a live_-prefixed compact JWT of 80 through
// 4096 bytes, and a refreshToken of exactly 64 lowercase hexadecimal characters;
// violations panic. The signed access token may be expired because it locates the session.
func (as *authService) Refresh(ctx context.Context, log *zap.Logger, accessToken, refreshToken string) (tokenPair, error) {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsError(validateAccessToken(accessToken), "accessToken param is invalid")
	pkg.IsError(validateRefreshToken(refreshToken), "refreshToken param is invalid")
	log.Debug("refreshing authentication session")

	// Refresh accepts an expired access token as a signed session locator; the
	// database rotation still validates the session and one-time refresh secret.
	accessClaims, err := as.decodeAccessToken(log, accessToken, false)
	if err != nil {
		return tokenPair{}, ErrUnauthorized
	}
	pair, accessTokenID, err := as.generatePair(log, accessClaims.Subject, accessClaims.SessionID)
	if err != nil {
		return tokenPair{}, err
	}

	now := time.Now()
	status, err := as.db.RotateSession(ctx, query.RotateSessionParams{
		SessionID:      accessClaims.SessionID,
		UserID:         accessClaims.Subject,
		OldRefreshHash: hashToken(refreshToken),
		NewRefreshHash: hashToken(pair.RefreshToken),
		AccessTokenID:  accessTokenID,
		ExpiresAt:      now.Add(refreshTokenTTL),
		ReuseBefore:    now.Add(-refreshReuseGraceTTL),
	})
	if err != nil {
		return tokenPair{}, errors.Join(ErrDb, err)
	}
	switch status {
	case refreshStatusRotated:
		return pair, nil
	case refreshStatusReused:
		log.Warn("refresh token reuse detected", zap.String("session_id", accessClaims.SessionID))
		return tokenPair{}, ErrSessionCompromised
	case refreshStatusStale:
		// A brief grace window tolerates two browser requests racing with the same
		// refresh token without treating ordinary concurrency as credential theft.
		log.Debug("ignoring concurrent refresh replay", zap.String("session_id", accessClaims.SessionID))
	case refreshStatusInvalid:
	default:
		return tokenPair{}, errors.Join(ErrDb, errors.New("unknown refresh status"))
	}
	return tokenPair{}, ErrUnauthorized
}

// Logout requires non-nil ctx and log and a live_-prefixed compact JWT of 80
// through 4096 bytes; violations panic. The signed token may be expired because
// it is used only as a session locator.
func (as *authService) Logout(ctx context.Context, log *zap.Logger, accessToken string) error {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsError(validateAccessToken(accessToken), "accessToken param is invalid")
	log.Debug("logging out authentication session")

	accessClaims, err := as.decodeAccessToken(log, accessToken, false)
	if err != nil {
		return ErrUnauthorized
	}
	rows, err := as.db.DeleteSession(ctx, query.DeleteSessionParams{
		SessionID: accessClaims.SessionID,
		UserID:    accessClaims.Subject,
	})
	if err != nil {
		return errors.Join(ErrDb, err)
	}
	if rows != 1 {
		return ErrUnauthorized
	}
	return nil
}

// Authenticate requires non-nil ctx and log and a live_-prefixed compact JWT of
// 80 through 4096 bytes; violations panic. Signature and temporal failures return
// ErrUnauthorized.
func (as *authService) Authenticate(ctx context.Context, log *zap.Logger, accessToken string) (string, error) {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsError(validateAccessToken(accessToken), "accessToken param is invalid")
	log.Debug("authenticating access token")

	accessClaims, err := as.decodeAccessToken(log, accessToken, true)
	if err != nil {
		return "", ErrUnauthorized
	}
	activeID, err := as.db.GetAccessTokenID(ctx, query.GetAccessTokenIDParams{
		SessionID: accessClaims.SessionID,
		UserID:    accessClaims.Subject,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrUnauthorized
	}
	if err != nil {
		return "", errors.Join(ErrDb, err)
	}
	if subtle.ConstantTimeCompare([]byte(activeID), []byte(accessClaims.ID)) != 1 {
		return "", ErrUnauthorized
	}
	return accessClaims.Subject, nil
}

// AuthenticateAPI requires a non-nil context and logger plus a bounded sk_-prefixed
// token. The token must still exist in storage and carry a valid signature.
func (as *authService) AuthenticateAPI(ctx context.Context, log *zap.Logger, apiToken string) (string, error) {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	if validateAPIToken(apiToken) != nil {
		return "", ErrUnauthorized
	}

	ownerID, err := as.db.FindApiTokenOwner(ctx, apiToken)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrUnauthorized
	}
	if err != nil {
		return "", errors.Join(ErrDb, err)
	}
	if _, err = as.apiToken(ownerID).Decode(apiToken); err != nil {
		return "", ErrUnauthorized
	}
	as.cacheUser(ownerID)
	return ownerID, nil
}

// NewApiToken requires non-nil ctx and log and a userId present in the user cache.
// title must be trimmed, valid UTF-8, control-free, 1 through 100 runes, and at
// most 400 bytes. Invalid trusted arguments panic.
func (as *authService) NewApiToken(ctx context.Context, log *zap.Logger, userId, title string) (string, string, error) {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsUserIdValidInM(as.userStore, userId, "userId is unknown")
	pkg.IsError(validateApiKeyTitle(title), "title param is invalid")
	log.Debug("creating API token")

	token, err := as.apiToken(userId).Issue()
	if err != nil {
		return "", "", err
	}
	id, err := as.db.CreateApiToken(ctx, query.CreateApiTokenParams{
		UserID: userId,
		Title:  title,
		Token:  token,
	})
	if err != nil {
		return "", "", errors.Join(ErrDb, err)
	}
	if uuid.Validate(id) != nil {
		return "", "", ErrDb
	}

	return defaultAuthPrefix + id, token, nil
}

// GetApiToken requires non-nil ctx and log, a userId present in the user cache,
// and keyId formatted as "sk_" followed by a UUID; violations panic.
func (as *authService) GetApiToken(ctx context.Context, log *zap.Logger, userId, keyId string) (string, error) {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsUserIdValidInM(as.userStore, userId, "userId is unknown")
	id, err := parseApiKeyId(keyId)
	pkg.IsError(err, "keyId param is invalid")
	log.Debug("getting API token")

	token, err := as.db.GetApiToken(ctx, query.GetApiTokenParams{
		ID:     id,
		UserID: userId,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrUnauthorized
	}
	if err != nil {
		return "", errors.Join(ErrDb, err)
	}
	_, err = as.apiToken(userId).Decode(token)
	if err != nil {
		return "", errors.Join(ErrDb, err)
	}

	return token, nil
}

// DeleteApiToken applies GetApiToken's argument rules. It returns ErrUnauthorized
// when no matching owned token is deleted.
func (as *authService) DeleteApiToken(ctx context.Context, log *zap.Logger, userId, keyId string) error {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsUserIdValidInM(as.userStore, userId, "userId is unknown")
	id, err := parseApiKeyId(keyId)
	pkg.IsError(err, "keyId param is invalid")
	log.Debug("deleting API token")

	rows, err := as.db.DeleteApiToken(ctx, query.DeleteApiTokenParams{
		ID:     id,
		UserID: userId,
	})
	if err != nil {
		return errors.Join(ErrDb, err)
	}
	if rows != 1 {
		return ErrUnauthorized
	}

	return nil
}

// ResetPassword requires non-nil ctx and log and an email that normalizes to a
// valid address of 3 through 320 bytes; violations panic. Valid absent or
// unverified addresses deliberately return nil.
func (as *authService) ResetPassword(ctx context.Context, log *zap.Logger, email string) error {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	email = normalizeEmail(email)
	pkg.IsFalse(email != "", "email param is invalid")
	log.Debug("requesting password reset")

	user, err := as.db.FindEmailCredentials(ctx, email)
	if errors.Is(err, sql.ErrNoRows) {
		// Password-reset requests deliberately do not reveal account existence.
		return nil
	}
	if err != nil {
		return errors.Join(ErrDb, err)
	}
	if !user.EmailVerified {
		// Unverified accounts are indistinguishable from absent accounts here.
		return nil
	}

	return as.sendCode(ctx, user.ID, email, emailpkg.PurposePasswordReset)
}

// ConfirmResetPassword requires non-nil ctx and log, an email that normalizes to
// a valid 3-through-320-byte address, and a code from 1000 through 9999;
// violations panic.
func (as *authService) ConfirmResetPassword(ctx context.Context, log *zap.Logger, req emailCodeReq) error {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsError(req.validate(), "req param is invalid")
	log.Debug("confirming password reset")

	email := normalizeEmail(req.Email)
	result, err := as.db.ConsumeEmailChallenge(ctx, query.ConsumeEmailChallengeParams{
		Email:    email,
		Purpose:  emailpkg.PurposePasswordReset,
		CodeHash: as.hashCode(email, emailpkg.PurposePasswordReset, req.Code),
		NowAt:    time.Now(),
	})
	if err != nil {
		return errors.Join(ErrDb, err)
	}
	if !result.Consumed {
		return ErrInvalidCode
	}

	return nil
}

func (as *authService) apiToken(userId string) *authToken {
	token := &authToken{
		issuer:   tokenIssuer,
		audience: tokenAudience,
		subject:  userId,
		secret:   as.secret,
	}
	token.cfg.idLength = accessTokenIDLength
	token.cfg.minAuthTokenLength = minAccessTokenLength
	token.cfg.maxAuthTokenLength = maxAccessTokenLength
	return token
}

func parseApiKeyId(keyId string) (string, error) {
	if !strings.HasPrefix(keyId, defaultAuthPrefix) {
		return "", ErrAuthKeyInvalid
	}
	id := strings.TrimPrefix(keyId, defaultAuthPrefix)
	if err := uuid.Validate(id); err != nil {
		return "", errors.Join(ErrAuthKeyInvalid, err)
	}
	return id, nil
}
