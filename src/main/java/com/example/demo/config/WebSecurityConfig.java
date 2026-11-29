package com.example.demo.config;

import com.example.demo.security.AppUserService;
import com.example.demo.security.LoginFailureHandler;
import com.example.demo.security.RoleBasedSuccessHandler;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.rememberme.PersistentTokenRepository;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter.ReferrerPolicy;

/**
 * Filter chain cho ứng dụng web (giao diện HTML), dùng session + form login.
 * Chạy sau các API chain (@Order(3)) và bắt mọi URL còn lại.
 */
@Configuration
@EnableWebSecurity
public class WebSecurityConfig {

    @Bean
    @Order(3)
    SecurityFilterChain webChain(HttpSecurity http,
                                 AppUserService userService,
                                 PersistentTokenRepository tokenRepository,
                                 SessionRegistry sessionRegistry) throws Exception {
        http
            // FEATURE: Phân quyền theo URL (thứ tự quan trọng: rule cụ thể đặt trước)
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/", "/login", "/register", "/css/**", "/error", "/403").permitAll()
                .requestMatchers("/admin/**").hasRole("ADMIN")
                .requestMatchers("/manager/**").hasRole("MANAGER")
                // Đổi mật khẩu phải đăng nhập "thật"; đăng nhập bằng cookie remember-me là chưa đủ
                .requestMatchers("/user/password").fullyAuthenticated()
                .requestMatchers("/user/**", "/documents/**").hasRole("USER")
                .anyRequest().authenticated()
            )

            // FEATURE: Form login tự viết + xử lý thành công/thất bại tùy biến
            .formLogin(form -> form
                .loginPage("/login")
                .successHandler(new RoleBasedSuccessHandler())   // chuyển trang theo role
                .failureHandler(new LoginFailureHandler())       // phân biệt sai mật khẩu / bị khóa / bị vô hiệu hóa
                .permitAll()
            )

            // FEATURE: Remember-me ("Ghi nhớ đăng nhập" 7 ngày), token lưu trong DB
            .rememberMe(rm -> rm
                .tokenRepository(tokenRepository)
                .userDetailsService(userService)
                .tokenValiditySeconds(7 * 24 * 60 * 60)
            )

            // FEATURE: Logout: hủy session, xóa cookie, xóa remember-me token
            .logout(logout -> logout
                .logoutUrl("/logout")                // chỉ chấp nhận POST, kèm CSRF token
                .logoutSuccessUrl("/?logout")
                .invalidateHttpSession(true)
                .deleteCookies("JSESSIONID", "remember-me")
            )

            // FEATURE: Quản lý session
            .sessionManagement(session -> session
                .sessionFixation(fixation -> fixation.changeSessionId()) // chống session fixation
                .maximumSessions(1)                                       // mỗi user chỉ 1 session
                .maxSessionsPreventsLogin(false)                          // đăng nhập mới đá session cũ
                .expiredUrl("/login?expired")
                .sessionRegistry(sessionRegistry)
            )

            // FEATURE: Trang 403 tùy biến (đã đăng nhập nhưng không đủ quyền)
            .exceptionHandling(ex -> ex.accessDeniedPage("/403"))

            // FEATURE: Security headers
            .headers(headers -> headers
                .contentSecurityPolicy(csp -> csp.policyDirectives(
                        "default-src 'self'; frame-ancestors 'none'; form-action 'self'"))
                .frameOptions(frame -> frame.deny())                    // chống clickjacking
                .referrerPolicy(ref -> ref.policy(ReferrerPolicy.SAME_ORIGIN))
                .permissionsPolicyHeader(pp -> pp.policy("camera=(), microphone=(), geolocation=()"))
            );

        // FEATURE: CSRF bật mặc định. Mọi <form th:action> đều được Thymeleaf tự chèn hidden input _csrf.
        return http.build();
    }
}
