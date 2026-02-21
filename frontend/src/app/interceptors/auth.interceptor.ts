import { HttpInterceptorFn, HttpRequest, HttpHandlerFn, HttpErrorResponse, HttpEvent } from '@angular/common/http';
import { inject } from '@angular/core';
import { Router } from '@angular/router';
import { catchError, switchMap, throwError, Observable, filter, take } from 'rxjs';
import { AuthService } from '../services/auth.service';

// Flag to prevent multiple simultaneous refresh attempts
let isRefreshing = false;
// Store pending requests to retry after refresh
let refreshSubject: Observable<string> | null = null;

/**
 * AuthInterceptor adds JWT token to outgoing requests and handles 401 errors
 * by attempting to refresh the access token using the refresh token cookie
 */
export const authInterceptor: HttpInterceptorFn = (req, next): Observable<HttpEvent<unknown>> => {
  const authService = inject(AuthService);
  const router = inject(Router);

  // Skip adding auth header for login and refresh endpoints
  if (req.url.includes('/auth/login') || req.url.includes('/auth/refresh')) {
    return next(req);
  }

  // Add Authorization header if we have a token
  const token = authService.getAccessToken();
  if (token) {
    req = addTokenHeader(req, token);
  }

  // Always include credentials for cookies
  req = req.clone({
    withCredentials: true
  });

  return next(req).pipe(
    catchError(error => {
      if (error instanceof HttpErrorResponse && error.status === 401) {
        // Token expired, try to refresh
        return handle401Error(req, next, authService, router);
      }
      return throwError(() => error);
    })
  );
};

/**
 * Adds Authorization header to request
 */
function addTokenHeader(req: HttpRequest<unknown>, token: string): HttpRequest<unknown> {
  return req.clone({
    headers: req.headers.set('Authorization', `Bearer ${token}`)
  });
}

/**
 * Handles 401 errors by refreshing the token and retrying the request
 */
function handle401Error(
  req: HttpRequest<unknown>,
  next: HttpHandlerFn,
  authService: AuthService,
  router: Router
): Observable<HttpEvent<unknown>> {
  if (!isRefreshing) {
    isRefreshing = true;
    refreshSubject = authService.refresh();

    return refreshSubject.pipe(
      switchMap(newToken => {
        isRefreshing = false;

        // Retry the original request with new token
        const newReq = addTokenHeader(req, newToken);
        return next(newReq);
      }),
      catchError(refreshError => {
        isRefreshing = false;
        refreshSubject = null;

        // Refresh failed, redirect to login with return URL
        const returnUrl = encodeURIComponent(router.url);
        router.navigate(['/login'], { queryParams: { returnUrl } });

        return throwError(() => refreshError);
      })
    );
  } else if (refreshSubject) {
    // Another refresh is in progress, wait for it and retry
    return refreshSubject.pipe(
      filter(token => token !== null),
      take(1),
      switchMap(newToken => {
        const newReq = addTokenHeader(req, newToken);
        return next(newReq);
      })
    );
  } else {
    return throwError(() => new Error('Refresh in progress but no subject available'));
  }
}
