package auth

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestGenerateAccessToken(t *testing.T) {
	service := NewTokenService("test-secret")

	token, err := service.GenerateAccessToken("user-123", "user@example.com")
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if token == "" {
		t.Fatal("expected token to not be empty")
	}
}

func TestGenerateRefreshToken(t *testing.T) {
	service := NewTokenService("test-secret")

	token, err := service.GenerateRefreshToken("user-123")
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if token == "" {
		t.Fatal("expected token to not be empty")
	}
}

func TestValidateToken_Valid(t *testing.T) {
	service := NewTokenService("test-secret")

	token, err := service.GenerateAccessToken("user-123", "user@example.com")
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	claims, err := service.ValidateToken(token)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if claims.Subject != "user-123" {
		t.Errorf("expected subject 'user-123', got %s", claims.Subject)
	}

	if claims.Email != "user@example.com" {
		t.Errorf("expected email 'user@example.com', got %s", claims.Email)
	}
}

func TestValidateToken_Invalid(t *testing.T) {
	service := NewTokenService("test-secret")

	_, err := service.ValidateToken("invalid.token.here")
	if err == nil {
		t.Fatal("expected error for invalid token")
	}
}

func TestValidateToken_WrongSecret(t *testing.T) {
	service1 := NewTokenService("secret-one")
	service2 := NewTokenService("secret-two")

	token, err := service1.GenerateAccessToken("user-123", "user@example.com")
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	_, err = service2.ValidateToken(token)
	if err == nil {
		t.Fatal("expected error for token with wrong secret")
	}
}

func TestValidateToken_Expired(t *testing.T) {
	service := NewTokenService("test-secret")

	// Create a token that expired 1 hour ago
	claims := TokenClaims{
		Subject: "user-123",
		Email:   "user@example.com",
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(-time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now().Add(-2 * time.Hour)),
			Subject:   "user-123",
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, err := token.SignedString([]byte("test-secret"))
	if err != nil {
		t.Fatalf("expected no error signing token, got %v", err)
	}

	_, err = service.ValidateToken(tokenString)
	if err == nil {
		t.Fatal("expected error for expired token")
	}
}

func TestTokenExpiry_AccessToken(t *testing.T) {
	service := NewTokenService("test-secret")

	token, err := service.GenerateAccessToken("user-123", "user@example.com")
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	// Parse token to check expiry
	parsed, err := jwt.ParseWithClaims(token, &TokenClaims{}, func(token *jwt.Token) (interface{}, error) {
		return []byte("test-secret"), nil
	})
	if err != nil {
		t.Fatalf("expected no error parsing token, got %v", err)
	}

	claims, ok := parsed.Claims.(*TokenClaims)
	if !ok {
		t.Fatal("expected claims to be TokenClaims")
	}

	// Access token should expire in roughly 15 minutes
	expectedExpiry := time.Now().Add(15 * time.Minute)
	diff := claims.ExpiresAt.Time.Sub(expectedExpiry)
	if diff < -time.Minute || diff > time.Minute {
		t.Errorf("expected expiry around 15 minutes, got diff of %v", diff)
	}
}

func TestTokenExpiry_RefreshToken(t *testing.T) {
	service := NewTokenService("test-secret")

	token, err := service.GenerateRefreshToken("user-123")
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	// Parse token to check expiry
	parsed, err := jwt.ParseWithClaims(token, &TokenClaims{}, func(token *jwt.Token) (interface{}, error) {
		return []byte("test-secret"), nil
	})
	if err != nil {
		t.Fatalf("expected no error parsing token, got %v", err)
	}

	claims, ok := parsed.Claims.(*TokenClaims)
	if !ok {
		t.Fatal("expected claims to be TokenClaims")
	}

	// Refresh token should expire in roughly 7 days
	expectedExpiry := time.Now().Add(7 * 24 * time.Hour)
	diff := claims.ExpiresAt.Time.Sub(expectedExpiry)
	if diff < -time.Hour || diff > time.Hour {
		t.Errorf("expected expiry around 7 days, got diff of %v", diff)
	}
}
