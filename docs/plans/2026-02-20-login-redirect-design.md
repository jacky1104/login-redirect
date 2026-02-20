# Login Redirect System Design

## Overview
A full-stack authentication system with return URL functionality. When an unauthenticated user accesses a protected page, they are redirected to login and then returned to their originally requested page after successful authentication.

## Tech Stack
- **Frontend**: Angular
- **Backend**: Go with Gin framework
- **Authentication**: Hybrid JWT + Session approach

## Architecture

### Components

#### Frontend (Angular)
- **AuthGuard**: Route guard that checks token validity before allowing navigation
- **AuthInterceptor**: HTTP interceptor that adds JWT to requests and handles 401 responses
- **AuthService**: Manages token storage, login/logout, and return URL handling
- **LoginComponent**: Login form that reads return URL and redirects after success

#### Backend (Gin)
- **AuthMiddleware**: Validates JWT on protected routes
- **AuthHandler**: Login/logout/refresh endpoints
- **TokenService**: JWT generation and validation

### Data Flow

1. User visits `/dashboard/reports`
2. AuthGuard checks token → missing/expired
3. Guard stores return URL in query param → navigates to `/login?returnUrl=%2Fdashboard%2Freports`
4. User submits credentials → POST `/api/auth/login`
5. Backend validates, returns `{accessToken, refreshToken}`
6. AuthService stores tokens, reads `returnUrl`, navigates to original page

## Token Strategy

### JWT Claims
```json
{
  "sub": "user-id",
  "email": "user@example.com",
  "exp": 1708454400,
  "iat": 1708450800
}
```

### Storage
- **Access Token**: In-memory only (Angular service), 15-minute expiry
- **Refresh Token**: HttpOnly, Secure, SameSite=Strict cookie, 7-day expiry

This approach minimizes XSS risk while maintaining session persistence.

## API Endpoints

| Endpoint | Method | Auth | Description |
|----------|--------|------|-------------|
| `/api/auth/login` | POST | No | Validate credentials, issue tokens |
| `/api/auth/refresh` | POST | No | Exchange refresh cookie for new access token |
| `/api/auth/logout` | POST | Yes | Invalidate refresh token |
| `/api/auth/me` | GET | Yes | Get current user info |

## Route Configuration

### Angular Routes
```typescript
const routes: Routes = [
  { path: 'login', component: LoginComponent, canActivate: [NoAuthGuard] },
  { path: 'dashboard', component: DashboardComponent, canActivate: [AuthGuard] },
];
```

### Guard Behavior
- **AuthGuard**: No token → store URL → redirect to `/login?returnUrl=...`
- **NoAuthGuard**: Valid token → redirect to dashboard (prevent login page access when already logged in)

## Error Handling

| Scenario | Response |
|----------|----------|
| Token expired | Interceptor queues request, calls refresh, retries |
| Refresh expired | Clear state, redirect to login with return URL |
| Invalid credentials | Show error on login form |
| Invalid return URL | Sanitize and default to `/dashboard` |

### Security: Return URL Sanitization
- Accept only relative URLs (starting with `/`)
- Reject absolute URLs to other domains
- Default to `/dashboard` if missing or invalid

## Testing

### Backend Tests
- `TestLogin_Success`: Valid credentials return tokens
- `TestLogin_Invalid`: Invalid credentials return 401
- `TestAuthMiddleware_Valid`: Valid JWT allows request
- `TestAuthMiddleware_Expired`: Expired JWT returns 401
- `TestRefresh_Success`: Valid refresh returns new access token
- `TestRefresh_Invalid`: Invalid refresh returns 401

### Frontend Tests
- AuthGuard allows authenticated users, redirects unauthenticated
- AuthInterceptor handles 401s and triggers refresh
- LoginComponent stores tokens and navigates to return URL
- LoginComponent shows errors for invalid credentials

### Integration Test
Full flow: Protected page → login → original page
