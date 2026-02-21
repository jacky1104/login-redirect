import { Injectable } from '@angular/core';
import { CanActivate, Router, UrlTree, ActivatedRouteSnapshot, RouterStateSnapshot } from '@angular/router';
import { Observable } from 'rxjs';
import { AuthService } from '../services/auth.service';

/**
 * NoAuthGuard prevents authenticated users from accessing login/register pages
 * Redirects to dashboard if already authenticated
 */
@Injectable({
  providedIn: 'root'
})
export class NoAuthGuard implements CanActivate {

  constructor(
    private authService: AuthService,
    private router: Router
  ) {}

  canActivate(
    route: ActivatedRouteSnapshot,
    state: RouterStateSnapshot
  ): Observable<boolean | UrlTree> | Promise<boolean | UrlTree> | boolean | UrlTree {

    // Check if user is already authenticated
    if (this.authService.isAuthenticated()) {
      // Already logged in - redirect to dashboard
      return this.router.createUrlTree(['/dashboard']);
    }

    // Not authenticated - allow access to login page
    return true;
  }
}
