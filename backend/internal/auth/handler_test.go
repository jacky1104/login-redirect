package auth

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
)

func setupHandlerTestRouter() (*gin.Engine, *AuthHandler) {
	gin.SetMode(gin.TestMode)
	router := gin.New()

	tokenService := NewTokenService("test-secret")
	// For testing, use a simple in-memory user store
	users := map[string]string{
		"user@example.com": "password123",
	}

	handler := NewAuthHandler(tokenService, users)
	return router, handler
}

func TestLogin_Success(t *testing.T) {
	router, handler := setupHandlerTestRouter()

	router.POST("/api/auth/login", handler.Login)

	body := map[string]string{
		"email":    "user@example.com",
		"password": "password123",
	}
	jsonBody, _ := json.Marshal(body)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBuffer(jsonBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var response map[string]interface{}
	err := json.Unmarshal(w.Body.Bytes(), &response)
	assert.NoError(t, err)

	// Check access token exists
	accessToken, ok := response["accessToken"].(string)
	assert.True(t, ok, "accessToken should be a string")
	assert.NotEmpty(t, accessToken)

	// Check refresh token cookie exists
	cookies := w.Result().Cookies()
	var refreshCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == "refresh_token" {
			refreshCookie = c
			break
		}
	}
	assert.NotNil(t, refreshCookie, "refresh_token cookie should be set")
	assert.NotEmpty(t, refreshCookie.Value)
	assert.True(t, refreshCookie.HttpOnly)
	assert.Equal(t, http.SameSiteStrictMode, refreshCookie.SameSite)
}

func TestLogin_InvalidCredentials(t *testing.T) {
	router, handler := setupHandlerTestRouter()

	router.POST("/api/auth/login", handler.Login)

	body := map[string]string{
		"email":    "user@example.com",
		"password": "wrongpassword",
	}
	jsonBody, _ := json.Marshal(body)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBuffer(jsonBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Contains(t, w.Body.String(), "Invalid credentials")
}

func TestLogin_UserNotFound(t *testing.T) {
	router, handler := setupHandlerTestRouter()

	router.POST("/api/auth/login", handler.Login)

	body := map[string]string{
		"email":    "nonexistent@example.com",
		"password": "password123",
	}
	jsonBody, _ := json.Marshal(body)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBuffer(jsonBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Contains(t, w.Body.String(), "Invalid credentials")
}

func TestLogin_InvalidRequest(t *testing.T) {
	router, handler := setupHandlerTestRouter()

	router.POST("/api/auth/login", handler.Login)

	// Missing password
	body := map[string]string{
		"email": "user@example.com",
	}
	jsonBody, _ := json.Marshal(body)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBuffer(jsonBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), "Email and password required")
}

func TestRefresh_Success(t *testing.T) {
	router, handler := setupHandlerTestRouter()

	router.POST("/api/auth/refresh", handler.Refresh)

	// First login to get a refresh token
	tokenService := NewTokenService("test-secret")
	refreshToken, _ := tokenService.GenerateRefreshToken("user-123")

	req := httptest.NewRequest(http.MethodPost, "/api/auth/refresh", nil)
	req.AddCookie(&http.Cookie{
		Name:  "refresh_token",
		Value: refreshToken,
	})
	w := httptest.NewRecorder()

	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var response map[string]interface{}
	err := json.Unmarshal(w.Body.Bytes(), &response)
	assert.NoError(t, err)

	accessToken, ok := response["accessToken"].(string)
	assert.True(t, ok)
	assert.NotEmpty(t, accessToken)
}

func TestRefresh_MissingCookie(t *testing.T) {
	router, handler := setupHandlerTestRouter()

	router.POST("/api/auth/refresh", handler.Refresh)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/refresh", nil)
	w := httptest.NewRecorder()

	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Contains(t, w.Body.String(), "Refresh token required")
}

func TestRefresh_InvalidToken(t *testing.T) {
	router, handler := setupHandlerTestRouter()

	router.POST("/api/auth/refresh", handler.Refresh)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/refresh", nil)
	req.AddCookie(&http.Cookie{
		Name:  "refresh_token",
		Value: "invalid.token.here",
	})
	w := httptest.NewRecorder()

	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Contains(t, w.Body.String(), "Invalid refresh token")
}

func TestLogout_Success(t *testing.T) {
	router, handler := setupHandlerTestRouter()

	router.POST("/api/auth/logout", AuthMiddleware(NewTokenService("test-secret")), handler.Logout)

	// First login to get tokens
	tokenService := NewTokenService("test-secret")
	accessToken, _ := tokenService.GenerateAccessToken("user-123", "user@example.com")

	req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	w := httptest.NewRecorder()

	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), "Logged out successfully")

	// Check refresh token cookie is cleared
	cookies := w.Result().Cookies()
	var refreshCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == "refresh_token" {
			refreshCookie = c
			break
		}
	}
	assert.NotNil(t, refreshCookie)
	assert.Empty(t, refreshCookie.Value) // Cookie should be cleared
}

func TestMe_Success(t *testing.T) {
	router, handler := setupHandlerTestRouter()

	router.GET("/api/auth/me", AuthMiddleware(NewTokenService("test-secret")), handler.Me)

	tokenService := NewTokenService("test-secret")
	accessToken, _ := tokenService.GenerateAccessToken("user-123", "user@example.com")

	req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	w := httptest.NewRecorder()

	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var response map[string]interface{}
	err := json.Unmarshal(w.Body.Bytes(), &response)
	assert.NoError(t, err)

	assert.Equal(t, "user-123", response["userID"])
	assert.Equal(t, "user@example.com", response["email"])
}
