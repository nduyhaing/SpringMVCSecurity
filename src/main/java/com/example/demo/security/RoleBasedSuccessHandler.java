package com.example.demo.security;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;

import java.io.IOException;

/**
 * FEATURE: AuthenticationSuccessHandler tùy biến.
 *  - Trước khi đăng nhập user đã mở một trang bảo vệ: quay lại đúng trang đó (saved request).
 *  - Ngược lại: chuyển hướng theo role (ADMIN -> /admin, MANAGER -> /manager, USER -> /user).
 */
public class RoleBasedSuccessHandler extends SavedRequestAwareAuthenticationSuccessHandler {

    private final RequestCache requestCache = new HttpSessionRequestCache();

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                        Authentication authentication) throws ServletException, IOException {
        if (requestCache.getRequest(request, response) != null) {
            super.onAuthenticationSuccess(request, response, authentication);
            return;
        }
        String target = hasRole(authentication, "ROLE_ADMIN") ? "/admin"
                : hasRole(authentication, "ROLE_MANAGER") ? "/manager"
                : "/user";
        clearAuthenticationAttributes(request);
        getRedirectStrategy().sendRedirect(request, response, target);
    }

    private static boolean hasRole(Authentication auth, String role) {
        return auth.getAuthorities().stream().anyMatch(a -> a.getAuthority().equals(role));
    }
}
