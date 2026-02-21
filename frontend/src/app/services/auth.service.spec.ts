import { TestBed } from '@angular/core/testing';
import { HttpClientTestingModule, HttpTestingController } from '@angular/common/http/testing';
import { AuthService, LoginCredentials } from './auth.service';

describe('AuthService', () => {
  let service: AuthService;
  let httpMock: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({
      imports: [HttpClientTestingModule],
      providers: [AuthService]
    });
    service = TestBed.inject(AuthService);
    httpMock = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    httpMock.verify();
  });

  it('should be created', () => {
    expect(service).toBeTruthy();
  });

  describe('login', () => {
    it('should login successfully and store token', (done) => {
      const credentials: LoginCredentials = {
        email: 'user@example.com',
        password: 'password123'
      };

      const mockResponse = {
        accessToken: 'mock-access-token',
        userID: 'user-123',
        email: 'user@example.com'
      };

      service.login(credentials).subscribe(response => {
        expect(response.accessToken).toBe('mock-access-token');
        expect(service.getAccessToken()).toBe('mock-access-token');
        expect(service.isAuthenticated()).toBe(true);
        done();
      });

      const req = httpMock.expectOne('http://localhost:8080/api/auth/login');
      expect(req.request.method).toBe('POST');
      expect(req.request.body).toEqual(credentials);
      expect(req.request.withCredentials).toBe(true);
      req.flush(mockResponse);
    });

    it('should handle login error', (done) => {
      const credentials: LoginCredentials = {
        email: 'user@example.com',
        password: 'wrongpassword'
      };

      service.login(credentials).subscribe({
        error: (error) => {
          expect(error).toBe('Invalid credentials');
          expect(service.isAuthenticated()).toBe(false);
          done();
        }
      });

      const req = httpMock.expectOne('http://localhost:8080/api/auth/login');
      req.flush({ error: 'Invalid credentials' }, { status: 401, statusText: 'Unauthorized' });
    });
  });

  describe('logout', () => {
    it('should logout and clear token', (done) => {
      // First login
      service.setAccessToken('mock-token');
      expect(service.isAuthenticated()).toBe(true);

      service.logout().subscribe(() => {
        expect(service.getAccessToken()).toBeNull();
        expect(service.isAuthenticated()).toBe(false);
        done();
      });

      const req = httpMock.expectOne('http://localhost:8080/api/auth/logout');
      expect(req.request.method).toBe('POST');
      req.flush({});
    });

    it('should clear token even if logout fails', (done) => {
      service.setAccessToken('mock-token');

      service.logout().subscribe(() => {
        expect(service.getAccessToken()).toBeNull();
        expect(service.isAuthenticated()).toBe(false);
        done();
      });

      const req = httpMock.expectOne('http://localhost:8080/api/auth/logout');
      req.flush({}, { status: 500, statusText: 'Server Error' });
    });
  });

  describe('refresh', () => {
    it('should refresh access token', (done) => {
      const mockResponse = { accessToken: 'new-access-token' };

      service.refresh().subscribe(token => {
        expect(token).toBe('new-access-token');
        expect(service.getAccessToken()).toBe('new-access-token');
        done();
      });

      const req = httpMock.expectOne('http://localhost:8080/api/auth/refresh');
      expect(req.request.method).toBe('POST');
      expect(req.request.withCredentials).toBe(true);
      req.flush(mockResponse);
    });

    it('should logout on refresh failure', (done) => {
      service.setAccessToken('old-token');

      service.refresh().subscribe({
        error: (error) => {
          expect(service.isAuthenticated()).toBe(false);
          expect(service.getAccessToken()).toBeNull();
          done();
        }
      });

      const req = httpMock.expectOne('http://localhost:8080/api/auth/refresh');
      req.flush({ error: 'Invalid refresh token' }, { status: 401, statusText: 'Unauthorized' });
    });
  });

  describe('getMe', () => {
    it('should get current user info', (done) => {
      service.setAccessToken('mock-token');
      const mockUser = { userID: 'user-123', email: 'user@example.com' };

      service.getMe().subscribe(user => {
        expect(user.userID).toBe('user-123');
        expect(user.email).toBe('user@example.com');
        done();
      });

      const req = httpMock.expectOne('http://localhost:8080/api/auth/me');
      expect(req.request.method).toBe('GET');
      req.flush(mockUser);
    });
  });
});
