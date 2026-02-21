# Login Redirect System

A full-stack authentication system with return URL functionality. When an unauthenticated user accesses a protected page, they are redirected to login and then returned to their originally requested page after successful authentication.

## Tech Stack

- **Frontend**: Angular 21 with standalone components
- **Backend**: Go with Gin framework
- **Authentication**: Hybrid JWT + Session approach
  - Access token: 15 minutes, stored in memory
  - Refresh token: 7 days, stored in HttpOnly cookie

## Authentication Flow Diagram

```
┌─────────┐     ┌──────────┐     ┌─────────────┐     ┌──────────┐     ┌──────────┐
│  User   │────▶│  Angular │────▶│  AuthGuard  │────▶│  Router  │────▶│ /login   │
└─────────┘     └──────────┘     └─────────────┘     └──────────┘     └──────────┘
     │                                                    │
     │ 1. Access /dashboard                               │
     │ 2. No token found                                  │ 3. Store returnUrl
     │ 4. Redirect to /login?returnUrl=/dashboard ───────▶│
     │                                                    │
     │◀───────────────────────────────────────────────────┘
     │
     │     ┌──────────┐     ┌──────────┐     ┌──────────┐
     └────▶│  Login   │────▶│  Go API  │────▶│ Validate │
           │  Form    │     │ /login   │     │  User    │
           └──────────┘     └──────────┘     └──────────┘
                │                 │                 │
                │                 │◀────────────────┘
                │                 │
                │                 ▼
                │           ┌──────────┐     ┌──────────────────────┐
                │           │ Generate │────▶│ Access Token (15min) │──┐
                │           │  Tokens  │     └──────────────────────┘  │
                │           └──────────┘     ┌──────────────────────┐  │
                │                            │ Refresh Token (7day) │  │
                │                            └──────────────────────┘  │
                │◀────────────────────────── Set-Cookie header ────────┘
                │
                ▼
           ┌──────────┐
           │ Navigate │────▶ /dashboard (from returnUrl)
           │to return │
           │   URL    │
           └──────────┘
```

## Token Refresh Flow (When Access Token Expires)

```
┌─────────┐     ┌─────────────┐     ┌─────────────┐     ┌──────────┐
│  User   │────▶│ API Call    │────▶│   Server    │────▶│  401     │
└─────────┘     │ with token  │     │ validates   │     │ Expired  │
                └─────────────┘     └─────────────┘     └──────────┘
                        │                                    │
                        │                                    │
                        ▼                                    │
                ┌─────────────┐                              │
                │ Interceptor │◀─────────────────────────────┘
                │ catches 401 │
                └─────────────┘
                        │
                        ▼
                ┌─────────────┐     ┌─────────────┐     ┌──────────┐
                │ POST /refresh│────▶│   Server    │────▶│ Validate │
                │ with cookie │     │ gets cookie │     │  refresh │
                └─────────────┘     └─────────────┘     └──────────┘
                                                           │
                        │◀─────────────────────────────────┘
                        │
                        ▼
                ┌─────────────┐
                │ Retry API   │────▶ Returns data
                │ with new    │
                │ access token│
                └─────────────┘
```

## Project Structure

```
login-redirect/
├── backend/
│   ├── cmd/server/main.go          # Gin server setup
│   └── internal/auth/
│       ├── token_service.go        # JWT generation/validation
│       ├── middleware.go           # AuthMiddleware
│       ├── handler.go              # Login/Refresh/Logout/Me endpoints
│       └── *_test.go               # Unit tests
└── frontend/
    └── src/app/
        ├── components/
        │   ├── login/              # Login form with returnUrl
        │   └── dashboard/          # Protected page
        ├── services/
        │   └── auth.service.ts     # Auth API calls
        ├── guards/
        │   ├── auth.guard.ts       # Protect routes (redirect to login)
        │   └── no-auth.guard.ts    # Prevent logged-in users from login
        └── interceptors/
            └── auth.interceptor.ts # Auto-refresh on 401
```

## Running the Application

### Backend
```bash
cd backend
go run cmd/server/main.go
# Server starts on http://localhost:8080
```

### Frontend
```bash
cd frontend
npm start
# Server starts on http://localhost:4200
```

## Demo Credentials

- **Email**: `user@example.com`
- **Password**: `password123`

## Testing the Return URL Flow

1. **Log out** (if logged in)
2. **Navigate directly** to `http://localhost:4200/dashboard`
3. **Observe**: Redirected to `/login?returnUrl=%2Fdashboard`
4. **Login** with demo credentials
5. **Observe**: Automatically redirected back to `/dashboard`

## API Endpoints

| Endpoint | Method | Auth | Description |
|----------|--------|------|-------------|
| `/api/auth/login` | POST | No | Validate credentials, issue tokens |
| `/api/auth/refresh` | POST | No | Exchange refresh cookie for new access token |
| `/api/auth/logout` | POST | Yes | Invalidate session |
| `/api/auth/me` | GET | Yes | Get current user info |
| `/api/protected` | GET | Yes | Example protected resource |

## Running Tests

### Backend Tests
```bash
cd backend
go test ./internal/auth/... -v
```

### Frontend Tests
```bash
cd frontend
ng test
```

## Token Security

| Token | Storage | Expiry | Access From |
|-------|---------|--------|-------------|
| Access Token | JavaScript memory | 15 min | `AuthService.getAccessToken()` |
| Refresh Token | HttpOnly cookie | 7 days | Server only (sent automatically) |

This design protects against XSS attacks - even if malicious JavaScript compromises the page, it cannot steal the refresh token.
