package com.example.demo.api;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;

@RestController
public class AuthApiController {

    private final JwtEncoder jwtEncoder;
    private final long ttlMinutes;

    public AuthApiController(JwtEncoder jwtEncoder, @Value("${app.jwt.ttl-minutes}") long ttlMinutes) {
        this.jwtEncoder = jwtEncoder;
        this.ttlMinutes = ttlMinutes;
    }

    /** Không cần đăng nhập. */
    @GetMapping("/api/public/hello")
    public Map<String, String> hello() {
        return Map.of("message", "API public, không cần token");
    }

    /**
     * FEATURE: Cấp JWT. Client gửi username/password qua HTTP Basic và nhận về access token.
     *   curl -u user:user123 -X POST http://localhost:8080/api/auth/token
     */
    @PostMapping("/api/auth/token")
    public Map<String, Object> token(Authentication authentication) {
        Instant now = Instant.now();
        List<String> roles = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority).toList();
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer("spring-mvc-security-demo")
                .issuedAt(now)
                .expiresAt(now.plus(ttlMinutes, ChronoUnit.MINUTES))
                .subject(authentication.getName())
                .claim("roles", roles)
                .build();
        JwsHeader header = JwsHeader.with(MacAlgorithm.HS256).build();
        String token = jwtEncoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
        return Map.of("access_token", token, "token_type", "Bearer", "expires_in", ttlMinutes * 60);
    }

    /** FEATURE: Đọc thông tin từ JWT bằng @AuthenticationPrincipal Jwt. */
    @GetMapping("/api/me")
    public Map<String, Object> me(@AuthenticationPrincipal Jwt jwt, Authentication authentication) {
        return Map.of(
                "username", jwt.getSubject(),
                "roles", jwt.getClaimAsStringList("roles"),
                "authorities", authentication.getAuthorities().stream().map(GrantedAuthority::getAuthority).toList(),
                "expiresAt", String.valueOf(jwt.getExpiresAt()));
    }
}
