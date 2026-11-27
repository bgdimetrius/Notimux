package auth

import (
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	defaultPrefix       = "nmx"
	defaultAuthPrefix   = "sk_"
	defaultAccessPrefix = "live_"
)

// authToken represents a signed API key. Unlike browser access tokens, it may be
// configured without expiration and is scoped to one user through Subject.
type authToken struct {
	issuer    string
	audience  string
	subject   string
	expiresIn *time.Duration
	secret    []byte

	cfg struct {
		idLength           int
		maxAuthTokenLength int
		minAuthTokenLength int
	}
}

// accessToken carries the session ID needed to validate the currently active
// token against server-side session state.
type accessToken struct {
	issuer    string
	audience  string
	subject   string
	expiresIn *time.Duration
	secret    []byte
	id        string
	// skipClaimsValidation disables temporal claim checks for refresh and logout.
	// Decode still checks signature, algorithm, issuer, audience, subject, and ID shapes.
	skipClaimsValidation bool

	cfg struct {
		idLength           int
		subjectLength      int
		sessionIDLength    int
		maxAuthTokenLength int
		minAuthTokenLength int
	}

	claims accessClaims
}

// Issue signs an API token and returns it with the sk_ prefix.
func (at *authToken) Issue() (string, error) {
	token, err := randomHex(16)
	if err != nil {
		return "", err
	}

	now := time.Now()
	claims := jwt.RegisteredClaims{
		Issuer:    at.issuer,
		Audience:  jwt.ClaimStrings{at.audience},
		Subject:   at.subject,
		ID:        token,
		IssuedAt:  jwt.NewNumericDate(now),
		NotBefore: jwt.NewNumericDate(now),
	}
	if at.expiresIn != nil {
		claims.ExpiresAt = jwt.NewNumericDate(now.Add(*at.expiresIn))
	}

	generatedToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(at.secret)
	if err != nil {
		return "", err
	}

	return defaultAuthPrefix + generatedToken, nil
}

// Validate checks the API-token prefix, length, and compact-JWT character structure without verifying its signature.
func (at *authToken) Validate(token string) error {
	if len(token) < at.cfg.minAuthTokenLength || len(token) > at.cfg.maxAuthTokenLength {
		return ErrTokenInvalid
	}

	if !strings.HasPrefix(token, defaultAuthPrefix) {
		return ErrTokenInvalid
	}

	dots := 0
	segmentLength := 0
	tokenWithoutPrefix := token[len(defaultAuthPrefix)-1:]
	for i := 0; i < len(tokenWithoutPrefix); i++ {
		if tokenWithoutPrefix[i] == '.' {
			if segmentLength == 0 || dots == 2 {
				return ErrTokenInvalid
			}
			dots++
			segmentLength = 0
			continue
		}
		if !isTokenCharacter(tokenWithoutPrefix[i]) {
			return ErrTokenInvalid
		}
		segmentLength++
	}
	if dots != 2 || segmentLength == 0 {
		return ErrTokenInvalid
	}

	return nil
}

// Decode validates the API-token structure, signing algorithm, signature, and required claim identifiers.
func (at *authToken) Decode(value string) (jwt.Claims, error) {
	err := at.Validate(value)
	if err != nil {
		return nil, err
	}

	rawToken := value[len(defaultAuthPrefix):]

	options := []jwt.ParserOption{
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(at.issuer),
		jwt.WithAudience(at.audience),
		jwt.WithSubject(at.subject),
	}
	if at.expiresIn != nil {
		options = append(options, jwt.WithExpirationRequired())
	}

	token, err := jwt.NewParser(options...).ParseWithClaims(
		rawToken, &jwt.RegisteredClaims{}, func(_ *jwt.Token) (any, error) {
			return at.secret, nil
		},
	)
	if err != nil {
		return nil, err
	}

	claims, ok := token.Claims.(*jwt.RegisteredClaims)
	if !ok || !token.Valid || !isLowerHex(claims.ID, at.cfg.idLength) {
		return nil, ErrUnauthorized
	}

	return claims, nil
}

// Issue signs an access token and returns it with the live_ prefix.
func (at *accessToken) Issue() (string, error) {
	var err error
	at.id, err = randomHex(16)
	if err != nil {
		return "", err
	}

	now := time.Now()
	accessClaims := accessClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    at.issuer,
			Audience:  jwt.ClaimStrings{at.audience},
			Subject:   at.subject,
			ID:        at.id,
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
		},
		SessionID: at.claims.SessionID,
	}
	if at.expiresIn != nil {
		accessClaims.ExpiresAt = jwt.NewNumericDate(now.Add(*at.expiresIn))
	}

	generatedToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, accessClaims).SignedString(at.secret)
	if err != nil {
		return "", err
	}

	return defaultAccessPrefix + generatedToken, nil
}

// Validate checks the access-token prefix, length, and compact-JWT character structure without verifying its signature.
func (at *accessToken) Validate(token string) error {
	if len(token) < at.cfg.minAuthTokenLength || len(token) > at.cfg.maxAuthTokenLength {
		return ErrTokenInvalid
	}

	if !strings.HasPrefix(token, defaultAccessPrefix) {
		return ErrTokenInvalid
	}

	dots := 0
	segmentLength := 0
	tokenWithoutPrefix := token[len(defaultAccessPrefix):]
	for i := 0; i < len(tokenWithoutPrefix); i++ {
		if tokenWithoutPrefix[i] == '.' {
			if segmentLength == 0 || dots == 2 {
				return ErrTokenInvalid
			}
			dots++
			segmentLength = 0
			continue
		}
		if !isTokenCharacter(tokenWithoutPrefix[i]) {
			return ErrTokenInvalid
		}
		segmentLength++
	}
	if dots != 2 || segmentLength == 0 {
		return ErrTokenInvalid
	}

	return nil
}

// Decode validates the access-token signature and required claims, applying temporal checks when configured.
func (at *accessToken) Decode(value string) (jwt.Claims, error) {
	err := at.Validate(value)
	if err != nil {
		return nil, err
	}

	rawToken := value[len(defaultAccessPrefix):]

	options := []jwt.ParserOption{
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
	}
	if at.skipClaimsValidation {
		options = append(options, jwt.WithoutClaimsValidation())
	} else {
		options = append(options,
			jwt.WithIssuer(at.issuer),
			jwt.WithAudience(at.audience),
		)
		if at.subject != "" {
			options = append(options, jwt.WithSubject(at.subject))
		}
		if at.expiresIn != nil {
			options = append(options, jwt.WithExpirationRequired())
		}
	}

	token, err := jwt.NewParser(options...).ParseWithClaims(
		rawToken, &accessClaims{}, func(_ *jwt.Token) (any, error) {
			return at.secret, nil
		},
	)
	if err != nil {
		return nil, err
	}

	accessClaims, ok := token.Claims.(*accessClaims)
	if !ok || !token.Valid ||
		accessClaims.Issuer != at.issuer ||
		!hasAudience(accessClaims.Audience, at.audience) ||
		(at.subject != "" && accessClaims.Subject != at.subject) ||
		!isLowerHex(accessClaims.Subject, at.cfg.subjectLength) ||
		!isLowerHex(accessClaims.ID, at.cfg.idLength) ||
		!isLowerHex(accessClaims.SessionID, at.cfg.sessionIDLength) {
		return nil, ErrUnauthorized
	}

	return accessClaims, nil
}

// accessClaims binds a short-lived JWT to its revocable server-side session.
type accessClaims struct {
	jwt.RegisteredClaims
	SessionID string `json:"sid"`
}
