package auth

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
)

// LoginRequest represents the login request body
type LoginRequest struct {
	Email    string `json:"email" binding:"required"`
	Password string `json:"password" binding:"required"`
}

// LoginResponse represents the login response
type LoginResponse struct {
	AccessToken string `json:"accessToken"`
	UserID      string `json:"userID"`
	Email       string `json:"email"`
}

// RefreshResponse represents the refresh response
type RefreshResponse struct {
	AccessToken string `json:"accessToken"`
}

// UserResponse represents the user info response
type UserResponse struct {
	UserID string `json:"userID"`
	Email  string `json:"email"`
}

// AuthHandler handles authentication endpoints
type AuthHandler struct {
	tokenService *TokenService
	users        map[string]string // email -> password (for demo purposes)
}

// NewAuthHandler creates a new AuthHandler
func NewAuthHandler(tokenService *TokenService, users map[string]string) *AuthHandler {
	return &AuthHandler{
		tokenService: tokenService,
		users:        users,
	}
}

// Login handles user login
// POST /api/auth/login
func (h *AuthHandler) Login(c *gin.Context) {
	var req LoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Email and password required"})
		return
	}

	// Validate credentials (demo: simple in-memory lookup)
	// In production, this would check against a database
	expectedPassword, exists := h.users[req.Email]
	if !exists || expectedPassword != req.Password {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid credentials"})
		return
	}

	// Generate user ID from email (for demo purposes)
	// In production, this would be the actual user ID from the database
	userID := "user-" + req.Email

	// Generate tokens
	accessToken, err := h.tokenService.GenerateAccessToken(userID, req.Email)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate access token"})
		return
	}

	refreshToken, err := h.tokenService.GenerateRefreshToken(userID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate refresh token"})
		return
	}

	// Set refresh token as HttpOnly cookie with SameSite=Strict
	c.SetSameSite(http.SameSiteStrictMode)
	c.SetCookie(
		"refresh_token",
		refreshToken,
		int(7*24*time.Hour.Seconds()), // 7 days in seconds
		"/",
		"",
		true,  // Secure (HTTPS only)
		true,  // HttpOnly
	)

	c.JSON(http.StatusOK, LoginResponse{
		AccessToken: accessToken,
		UserID:      userID,
		Email:       req.Email,
	})
}

// Refresh handles token refresh
// POST /api/auth/refresh
func (h *AuthHandler) Refresh(c *gin.Context) {
	// Get refresh token from cookie
	refreshToken, err := c.Cookie("refresh_token")
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Refresh token required"})
		return
	}

	// Validate refresh token
	claims, err := h.tokenService.ValidateToken(refreshToken)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid refresh token"})
		return
	}

	// Get user email from claims or storage
	// For demo, we'll use a simple mapping
	email := claims.Email
	if email == "" {
		// Try to extract from userID (which is email-based in our demo)
		email = claims.Subject[len("user-"):]
	}

	// Generate new access token
	accessToken, err := h.tokenService.GenerateAccessToken(claims.Subject, email)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate access token"})
		return
	}

	c.JSON(http.StatusOK, RefreshResponse{
		AccessToken: accessToken,
	})
}

// Logout handles user logout
// POST /api/auth/logout
func (h *AuthHandler) Logout(c *gin.Context) {
	// Clear the refresh token cookie by setting it to expire immediately
	c.SetCookie(
		"refresh_token",
		"",
		-1, // Expire immediately
		"/",
		"",
		true,
		true,
	)

	c.JSON(http.StatusOK, gin.H{"message": "Logged out successfully"})
}

// Me returns the current user's information
// GET /api/auth/me
func (h *AuthHandler) Me(c *gin.Context) {
	userID, exists := c.Get("userID")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "User not authenticated"})
		return
	}

	email, _ := c.Get("email")

	c.JSON(http.StatusOK, UserResponse{
		UserID: userID.(string),
		Email:  email.(string),
	})
}
