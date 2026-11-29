package com.example.demo.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler;

import java.io.IOException;

/**
 * FEATURE: AuthenticationFailureHandler tùy biến: báo lỗi khác nhau tùy loại exception.
 */
public class LoginFailureHandler extends SimpleUrlAuthenticationFailureHandler {

    @Override
    public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response,
                                        AuthenticationException exception) throws IOException {
        String code;
        if (exception instanceof LockedException) {
            code = "locked";
        } else if (exception instanceof DisabledException) {
            code = "disabled";
        } else {
            code = "bad";      // BadCredentialsException: không tiết lộ user có tồn tại hay không
        }
        getRedirectStrategy().sendRedirect(request, response, "/login?error=" + code);
    }
}
