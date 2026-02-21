package main

import (
	"log"
	"os"

	"login-redirect/internal/auth"

	"github.com/gin-gonic/gin"
)

func main() {
	// Get JWT secret from environment or use a default (for development only)
	jwtSecret := os.Getenv("JWT_SECRET")
	if jwtSecret == "" {
		jwtSecret = "your-secret-key-change-in-production"
		log.Println("Warning: Using default JWT secret. Set JWT_SECRET environment variable in production.")
	}

	// Initialize services
	tokenService := auth.NewTokenService(jwtSecret)

	// Demo user store (replace with database in production)
	users := map[string]string{
		"user@example.com": "password123",
		"admin@example.com": "admin123",
	}

	// Initialize handlers
	authHandler := auth.NewAuthHandler(tokenService, users)

	// Setup router
	router := gin.Default()

	// CORS middleware (for development)
	router.Use(func(c *gin.Context) {
		c.Writer.Header().Set("Access-Control-Allow-Origin", "http://localhost:4200")
		c.Writer.Header().Set("Access-Control-Allow-Credentials", "true")
		c.Writer.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		c.Writer.Header().Set("Access-Control-Allow-Headers", "Origin, Content-Type, Content-Length, Accept-Encoding, X-CSRF-Token, Authorization")

		if c.Request.Method == "OPTIONS" {
			c.AbortWithStatus(204)
			return
		}

		c.Next()
	})

	// Auth routes (public)
	authGroup := router.Group("/api/auth")
	{
		authGroup.POST("/login", authHandler.Login)
		authGroup.POST("/refresh", authHandler.Refresh)
		authGroup.POST("/logout", authMiddleware(tokenService), authHandler.Logout)
		authGroup.GET("/me", authMiddleware(tokenService), authHandler.Me)
	}

	// Protected routes
	protected := router.Group("/api")
	protected.Use(authMiddleware(tokenService))
	{
		protected.GET("/protected", func(c *gin.Context) {
			userID, _ := c.Get("userID")
			c.JSON(200, gin.H{
				"message": "This is a protected resource",
				"userID":  userID,
			})
		})
	}

	// Health check (public)
	router.GET("/health", func(c *gin.Context) {
		c.JSON(200, gin.H{"status": "ok"})
	})

	// Start server
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	log.Printf("Server starting on port %s", port)
	if err := router.Run(":" + port); err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}
}

func authMiddleware(tokenService *auth.TokenService) gin.HandlerFunc {
	return auth.AuthMiddleware(tokenService)
}
