# Spring MVC Security Demo

Spring Boot 3.5 · Spring MVC · Spring Security 6 · Thymeleaf · H2 · JWT

## Chạy

```bash
mvn spring-boot:run        # http://localhost:8080
mvn test                   # chạy toàn bộ test bảo mật
```

| Username | Password   | Role    | Ghi chú                              |
|----------|------------|---------|--------------------------------------|
| user     | user123    | USER    | chỉ thấy tài liệu của mình           |
| manager  | manager123 | MANAGER | có cả quyền USER (role hierarchy)    |
| admin    | admin123   | ADMIN   | có cả quyền MANAGER và USER          |
| bob      | bob123     | USER    | bị vô hiệu hóa, không đăng nhập được |

## Bản đồ tính năng

| # | Tính năng | Nằm ở đâu |
|---|-----------|-----------|
| 1 | Nhiều `SecurityFilterChain` (token / API / web) | `ApiSecurityConfig`, `WebSecurityConfig` |
| 2 | Phân quyền theo URL (`permitAll`, `hasRole`, `fullyAuthenticated`) | `WebSecurityConfig` |
| 3 | Form login tự viết | `WebSecurityConfig`, `login.html` |
| 4 | Success handler: chuyển trang theo role và nhớ trang đang mở dở | `RoleBasedSuccessHandler` |
| 5 | Failure handler: phân biệt sai mật khẩu / bị khóa / bị vô hiệu hóa | `LoginFailureHandler` |
| 6 | User lưu trong DB (`JdbcUserDetailsManager`) | `AppUserService`, `schema.sql` |
| 7 | Mã hóa mật khẩu (`DelegatingPasswordEncoder`, BCrypt) | `CommonSecurityConfig` |
| 8 | Đăng ký, đổi mật khẩu | `AccountController` |
| 9 | Khóa tài khoản sau 3 lần nhập sai (brute-force) | `LoginAttemptService`, `AuthenticationEventListener` |
| 10 | Vô hiệu hóa tài khoản (`DisabledException`) | `AdminController` |
| 11 | Role hierarchy: ADMIN > MANAGER > USER | `CommonSecurityConfig` |
| 12 | Remember-me kiểu persistent token (bảng `persistent_logins`) | `WebSecurityConfig` |
| 13 | Logout: hủy session, xóa cookie | `WebSecurityConfig` |
| 14 | Session: chống fixation, tối đa 1 session/user, đá session từ trang admin | `WebSecurityConfig`, `AdminController` |
| 15 | CSRF (form) và tắt CSRF cho API stateless | cả hai config |
| 16 | Security headers: CSP, X-Frame-Options, Referrer-Policy, Permissions-Policy | `WebSecurityConfig` |
| 17 | Trang 403 tùy biến | `403.html` |
| 18 | `@PreAuthorize`, `@PostAuthorize`, `@PostFilter` | `DocumentService` |
| 19 | `@Secured`, `@RolesAllowed` (JSR-250) | `DocumentService` |
| 20 | SpEL gọi bean tự viết: `@documentSecurity.isOwner(#id, authentication)` | `DocumentSecurity` |
| 21 | `@AuthenticationPrincipal` (UserDetails và Jwt) | `PageController`, `AuthApiController` |
| 22 | Thymeleaf `sec:authorize`, `sec:authentication` | `fragments.html`, `user.html` |
| 23 | Sự kiện xác thực (audit log) | `AuthenticationEventListener` |
| 24 | REST API: HTTP Basic để lấy token, JWT Bearer để gọi API | `ApiSecurityConfig`, `AuthApiController` |
| 25 | Lỗi 401/403 trả JSON cho API | `ApiErrorHandler` |
| 26 | CORS cho `/api/**` | `CommonSecurityConfig` |
| 27 | Test bảo mật: `@WithMockUser`, `formLogin()`, `csrf()`, `jwt()`, `httpBasic()` | `SecurityTests` |

## Thử REST API bằng curl

```bash
# 1. Lấy JWT bằng username/password (HTTP Basic)
TOKEN=$(curl -s -u user:user123 -X POST http://localhost:8080/api/auth/token | sed 's/.*"access_token":"\([^"]*\)".*/\1/')

# 2. Gọi API với Bearer token
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/me
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/documents      # chỉ tài liệu của user
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/documents/3    # 403 JSON
curl -X DELETE -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/documents/1  # 403, cần ADMIN

# 3. Không có token
curl http://localhost:8080/api/me                # 401 JSON
curl http://localhost:8080/api/public/hello      # 200
```

## Kịch bản thử trên trình duyệt

1. Đăng nhập `user`, mở `/documents/3` (của manager): bị 403 bởi `@PostAuthorize`.
2. Nhập sai mật khẩu `user` 3 lần: bị khóa. Đăng nhập `admin`, vào `/admin` bấm "Mở khóa".
3. Đăng nhập `user` ở Chrome rồi ở Firefox: tab Chrome bị đá ra `/login?expired`.
4. Đăng nhập có tick "Ghi nhớ", xóa cookie `JSESSIONID`, tải lại: vẫn đăng nhập (RememberMe),
   nhưng `/user/password` yêu cầu đăng nhập lại.
5. Đăng nhập `admin`, vào `/admin`, bấm "Vô hiệu hóa" một user: user đó không đăng nhập được nữa.

## Chưa có trong demo (cần hạ tầng ngoài)

- OAuth2 Login (Google/GitHub): thêm `spring-boot-starter-oauth2-client` và `.oauth2Login()`, cần client-id/secret.
- LDAP / Active Directory, SAML2, MFA/OTP, WebAuthn (passkey).
