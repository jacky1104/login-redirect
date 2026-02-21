import { Injectable } from '@angular/core';
import { CanActivate, Router, UrlTree, ActivatedRouteSnapshot, RouterStateSnapshot } from '@angular/router';
import { Observable, map, take } from 'rxjs';
import { AuthService } from '../services/auth.service';

/**
 * AuthGuard protects routes that require authentication
 * Redirects to login page with return URL if not authenticated
 */
@Injectable({
  providedIn: 'root'
})
export class AuthGuard implements CanActivate {

  constructor(
    private authService: AuthService,
    private router: Router
  ) {}

  canActivate(
    route: ActivatedRouteSnapshot,
    state: RouterStateSnapshot
  ): Observable<boolean | UrlTree> | Promise<boolean | UrlTree> | boolean | UrlTree {

    // Check if user has an access token
    if (this.authService.isAuthenticated()) {
      return true;
    }

    // Not authenticated - redirect to login with return URL
    const returnUrl = encodeURIComponent(state.url);
    return this.router.createUrlTree(['/login'], {
      queryParams: { returnUrl }
    });
  }
}
