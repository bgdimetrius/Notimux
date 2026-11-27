package auth

import (
	"errors"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"go.uber.org/zap"
)

// TestAuthTokenIssueAndDecode verifies issued API keys carry the required prefix and signed identity claims.
func TestAuthTokenIssueAndDecode(t *testing.T) {
	const userID = "00112233445566778899aabbccddeeff"
	service := &authService{secret: []byte(testJWTSecret)}
	token := service.apiToken(userID)

	value, err := token.Issue()
	if err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	if err = token.Validate(value); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	decoded, err := token.Decode(value)
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	claims, ok := decoded.(*jwt.RegisteredClaims)
	if !ok {
		t.Fatalf("Decode() claims type = %T; want *jwt.RegisteredClaims", decoded)
	}
	if claims.Subject != userID || claims.ID == "" {
		t.Fatalf("decoded claims = %#v; want subject %q and a token ID", claims, userID)
	}
}

// TestAuthTokenValidateRejectsMalformedValues verifies structural validation rejects malformed API keys.
func TestAuthTokenValidateRejectsMalformedValues(t *testing.T) {
	service := &authService{secret: []byte(testJWTSecret)}
	token := service.apiToken("00112233445566778899aabbccddeeff")
	tests := []string{
		"",
		"live_header.payload.signature",
		stringsOfLength("sk_header..signature", minAccessTokenLength),
		stringsOfLength("sk_header.payload.signature!", minAccessTokenLength),
	}

	for _, value := range tests {
		if err := token.Validate(value); !errors.Is(err, ErrTokenInvalid) {
			t.Fatalf("Validate(%q) error = %v; want ErrTokenInvalid", value, err)
		}
	}
}

// TestAccessTokenPairCarriesSessionIdentity verifies browser access tokens bind user, session, and unique token IDs.
func TestAccessTokenPairCarriesSessionIdentity(t *testing.T) {
	const userID = "00112233445566778899aabbccddeeff"
	const sessionID = "ffeeddccbbaa99887766554433221100"
	service := &authService{secret: []byte(testJWTSecret)}

	first, firstID, err := service.generatePair(zap.NewNop(), userID, sessionID)
	if err != nil {
		t.Fatalf("generate first pair: %v", err)
	}
	second, secondID, err := service.generatePair(zap.NewNop(), userID, sessionID)
	if err != nil {
		t.Fatalf("generate second pair: %v", err)
	}
	if first.AccessToken == second.AccessToken || firstID == secondID {
		t.Fatal("immediately issued access tokens are not unique")
	}
	claims, err := service.decodeAccessToken(zap.NewNop(), first.AccessToken, true)
	if err != nil {
		t.Fatalf("decode access token: %v", err)
	}
	if claims.Subject != userID || claims.SessionID != sessionID || claims.ID != firstID {
		t.Fatalf("decoded access claims = %#v; want user, session, and token identity", claims)
	}
}
