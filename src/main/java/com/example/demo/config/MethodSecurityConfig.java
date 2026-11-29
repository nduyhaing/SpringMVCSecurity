package com.example.demo.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;

/**
 * FEATURE: Phân quyền theo method.
 *  - prePostEnabled (mặc định bật): @PreAuthorize, @PostAuthorize, @PreFilter, @PostFilter
 *  - securedEnabled: @Secured("ROLE_ADMIN")
 *  - jsr250Enabled:  @RolesAllowed("MANAGER")
 */
@Configuration
@EnableMethodSecurity(securedEnabled = true, jsr250Enabled = true)
public class MethodSecurityConfig {
}
