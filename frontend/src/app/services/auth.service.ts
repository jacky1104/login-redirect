import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { BehaviorSubject, Observable, of, throwError } from 'rxjs';
import { catchError, map, tap } from 'rxjs/operators';

export interface LoginCredentials {
  email: string;
  password: string;
}

export interface LoginResponse {
  accessToken: string;
  userID: string;
  email: string;
}

export interface User {
  userID: string;
  email: string;
}

@Injectable({
  providedIn: 'root'
})
export class AuthService {
  private apiUrl = 'http://localhost:8080/api/auth';
  private accessToken: string | null = null;
  private currentUserSubject = new BehaviorSubject<User | null>(null);
  public currentUser$ = this.currentUserSubject.asObservable();

  constructor(private http: HttpClient) {
    // Check if we have a stored user (but token is in memory only)
    // Token is lost on page refresh, which is intentional for security
  }

  /**
   * Login with email and password
   * Stores access token in memory and refresh token in HttpOnly cookie
   */
  login(credentials: LoginCredentials): Observable<LoginResponse> {
    return this.http.post<LoginResponse>(`${this.apiUrl}/login`, credentials, {
      withCredentials: true // Include cookies
    }).pipe(
      tap(response => {
        this.accessToken = response.accessToken;
        this.currentUserSubject.next({
          userID: response.userID,
          email: response.email
        });
      }),
      catchError(error => {
        return throwError(() => error.error?.error || 'Login failed');
      })
    );
  }

  /**
   * Refresh the access token using the refresh token cookie
   */
  refresh(): Observable<string> {
    return this.http.post<{ accessToken: string }>(`${this.apiUrl}/refresh`, {}, {
      withCredentials: true
    }).pipe(
      tap(response => {
        this.accessToken = response.accessToken;
      }),
      map(response => response.accessToken),
      catchError(error => {
        this.logout();
        return throwError(() => error.error?.error || 'Session expired');
      })
    );
  }

  /**
   * Logout - clears access token from memory and refresh token from cookie
   */
  logout(): Observable<void> {
    return this.http.post<void>(`${this.apiUrl}/logout`, {}, {
      headers: {
        'Authorization': `Bearer ${this.accessToken || ''}`
      },
      withCredentials: true
    }).pipe(
      tap(() => {
        this.accessToken = null;
        this.currentUserSubject.next(null);
      }),
      catchError(() => {
        // Even if server logout fails, clear local state
        this.accessToken = null;
        this.currentUserSubject.next(null);
        return of(void 0);
      })
    );
  }

  /**
   * Get current user info
   */
  getMe(): Observable<User> {
    return this.http.get<User>(`${this.apiUrl}/me`, {
      headers: {
        'Authorization': `Bearer ${this.accessToken || ''}`
      },
      withCredentials: true
    }).pipe(
      tap(user => {
        this.currentUserSubject.next(user);
      }),
      catchError(error => {
        return throwError(() => error.error?.error || 'Failed to get user info');
      })
    );
  }

  /**
   * Get the current access token
   */
  getAccessToken(): string | null {
    return this.accessToken;
  }

  /**
   * Check if user is authenticated
   */
  isAuthenticated(): boolean {
    return this.accessToken !== null;
  }

  /**
   * Set the access token (used by interceptor after refresh)
   */
  setAccessToken(token: string): void {
    this.accessToken = token;
  }
}
