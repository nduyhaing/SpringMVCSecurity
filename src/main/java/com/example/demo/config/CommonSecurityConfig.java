package com.example.demo.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.access.hierarchicalroles.RoleHierarchyImpl;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.core.session.SessionRegistryImpl;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.authentication.rememberme.JdbcTokenRepositoryImpl;
import org.springframework.security.web.authentication.rememberme.PersistentTokenRepository;
import org.springframework.security.web.session.HttpSessionEventPublisher;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import javax.sql.DataSource;
import java.util.List;

/**
 * Các bean dùng chung cho cả web chain và API chain.
 */
@Configuration
public class CommonSecurityConfig {

    /**
     * FEATURE: Mã hóa mật khẩu bằng DelegatingPasswordEncoder.
     * Hash được lưu kèm tiền tố thuật toán, ví dụ "{bcrypt}$2a$10$...", nên sau này có thể
     * đổi sang argon2 mà các mật khẩu cũ vẫn đăng nhập được.
     */
    @Bean
    PasswordEncoder passwordEncoder() {
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
    }

    /**
     * FEATURE: Phân cấp role (role hierarchy). ADMIN có luôn quyền của MANAGER, MANAGER có luôn quyền của USER.
     * Bean này tự được áp dụng cho authorizeHttpRequests, @PreAuthorize/@Secured/@RolesAllowed và sec:authorize.
     */
    @Bean
    static RoleHierarchy roleHierarchy() {
        return RoleHierarchyImpl.fromHierarchy("""
                ROLE_ADMIN > ROLE_MANAGER
                ROLE_MANAGER > ROLE_USER
                """);
    }

    /** FEATURE: Theo dõi các session đang hoạt động (giới hạn số session, trang admin "ai đang online"). */
    @Bean
    SessionRegistry sessionRegistry() {
        return new SessionRegistryImpl();
    }

    /** Báo cho SessionRegistry biết khi session bị hủy (bắt buộc khi dùng maximumSessions). */
    @Bean
    HttpSessionEventPublisher httpSessionEventPublisher() {
        return new HttpSessionEventPublisher();
    }

    /** FEATURE: Remember-me kiểu persistent token, lưu trong bảng persistent_logins. */
    @Bean
    PersistentTokenRepository persistentTokenRepository(DataSource dataSource) {
        var repo = new JdbcTokenRepositoryImpl();
        repo.setDataSource(dataSource);
        return repo;
    }

    /** FEATURE: CORS cho REST API, ví dụ một SPA chạy ở http://localhost:3000. */
    @Bean
    CorsConfigurationSource corsConfigurationSource() {
        var config = new CorsConfiguration();
        config.setAllowedOrigins(List.of("http://localhost:3000"));
        config.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE", "OPTIONS"));
        config.setAllowedHeaders(List.of("Authorization", "Content-Type"));
        config.setMaxAge(3600L);
        var source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/api/**", config);
        return source;
    }
}
