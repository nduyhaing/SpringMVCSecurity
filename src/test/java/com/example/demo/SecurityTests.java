package com.example.demo;

import com.example.demo.security.AppUserService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.*;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
class SecurityTests {

    @Autowired MockMvc mvc;
    @Autowired AppUserService users;
    @Autowired JdbcTemplate jdbc;
    @Autowired ObjectMapper json;
    @Autowired com.example.demo.document.DocumentRepository documents;

    @Nested
    class UrlAuthorization {
        @Test
        void publicPagesAreOpen() throws Exception {
            mvc.perform(get("/")).andExpect(status().isOk());
            mvc.perform(get("/login")).andExpect(status().isOk());
            mvc.perform(get("/register")).andExpect(status().isOk());
        }

        @Test
        void anonymousIsRedirectedToLogin() throws Exception {
            mvc.perform(get("/user")).andExpect(status().is3xxRedirection())
               .andExpect(redirectedUrlPattern("**/login"));
        }

        @Test
        @WithMockUser(username = "user", roles = "USER")
        void userCannotOpenAdminOrManager() throws Exception {
            mvc.perform(get("/admin")).andExpect(status().isForbidden()).andExpect(forwardedUrl("/403"));
            mvc.perform(get("/manager")).andExpect(status().isForbidden());
        }

        @Test
        @WithMockUser(username = "admin", roles = "ADMIN")
        void roleHierarchyLetsAdminIntoEverything() throws Exception {
            mvc.perform(get("/admin")).andExpect(status().isOk());
            mvc.perform(get("/manager")).andExpect(status().isOk());       // + @RolesAllowed("MANAGER")
            mvc.perform(get("/documents")).andExpect(status().isOk());
        }
    }

    @Nested
    class FormLogin {
        @Test
        void correctPasswordLogsInAndRedirectsByRole() throws Exception {
            mvc.perform(formLogin().user("admin").password("admin123"))
               .andExpect(authenticated().withUsername("admin"))
               .andExpect(redirectedUrl("/admin"));
            mvc.perform(formLogin().user("manager").password("manager123")).andExpect(redirectedUrl("/manager"));
            mvc.perform(formLogin().user("user").password("user123")).andExpect(redirectedUrl("/user"));
        }

        @Test
        void wrongPassword() throws Exception {
            mvc.perform(formLogin().user("user").password("wrong"))
               .andExpect(unauthenticated()).andExpect(redirectedUrl("/login?error=bad"));
        }

        @Test
        void disabledAccount() throws Exception {
            mvc.perform(formLogin().user("bob").password("bob123"))
               .andExpect(unauthenticated()).andExpect(redirectedUrl("/login?error=disabled"));
        }

        @Test
        void accountIsLockedAfterThreeFailures() throws Exception {
            users.register("victim", "victim123", "USER");
            for (int i = 0; i < 3; i++) {
                mvc.perform(formLogin().user("victim").password("guess" + i));
            }
            // Mật khẩu đúng cũng bị từ chối khi đã bị khóa
            mvc.perform(formLogin().user("victim").password("victim123"))
               .andExpect(unauthenticated()).andExpect(redirectedUrl("/login?error=locked"));
        }

        @Test
        void savedRequestIsRestoredAndSessionIdChangesAfterLogin() throws Exception {
            // Mở trang bảo vệ khi chưa login -> request được lưu vào session
            MockHttpSession session = (MockHttpSession) mvc.perform(get("/documents"))
                    .andReturn().getRequest().getSession();
            String idBefore = session.getId();

            MvcResult result = mvc.perform(post("/login").session(session).with(csrf())
                            .param("username", "user").param("password", "user123"))
               .andExpect(redirectedUrl("http://localhost/documents?continue"))
               .andReturn();

            // Chống session fixation: id session đổi sau khi đăng nhập
            assertThat(result.getRequest().getSession().getId()).isNotEqualTo(idBefore);
        }
    }

    @Nested
    class RememberMe {
        @Test
        void loginWithRememberMeStoresTokenInDatabase() throws Exception {
            mvc.perform(post("/login").with(csrf())
                            .param("username", "manager").param("password", "manager123")
                            .param("remember-me", "on"))
               .andExpect(cookie().exists("remember-me"));
            Integer count = jdbc.queryForObject(
                    "select count(*) from persistent_logins where username = 'manager'", Integer.class);
            assertThat(count).isPositive();
        }

        @Test
        void rememberMeUserMustReLoginToChangePassword() throws Exception {
            mvc.perform(get("/user/password").with(user("user").roles("USER")))
               .andExpect(status().isOk());
            mvc.perform(get("/user/password").with(authentication(
                    new org.springframework.security.authentication.RememberMeAuthenticationToken(
                            "key", "user", java.util.List.of(new SimpleGrantedAuthority("ROLE_USER"))))))
               .andExpect(status().is3xxRedirection())
               .andExpect(redirectedUrlPattern("**/login"));
        }
    }

    @Nested
    class Csrf {
        @Test
        @WithMockUser
        void postWithoutCsrfTokenIsRejected() throws Exception {
            mvc.perform(post("/logout")).andExpect(status().isForbidden());
            mvc.perform(post("/logout").with(csrf())).andExpect(redirectedUrl("/?logout"));
        }

        @Test
        void loginPageContainsCsrfToken() throws Exception {
            mvc.perform(get("/login")).andExpect(content().string(containsString("name=\"_csrf\"")));
        }
    }

    @Nested
    class MethodSecurity {
        @Test
        @WithMockUser(username = "user", roles = "USER")
        void postFilterShowsOnlyOwnDocuments() throws Exception {
            mvc.perform(get("/documents"))
               .andExpect(content().string(containsString("Kế hoạch học Spring Security")))
               .andExpect(content().string(not(containsString("Báo cáo phòng ban Q3"))));
        }

        @Test
        @WithMockUser(username = "user", roles = "USER")
        void postAuthorizeBlocksOtherPeoplesDocument() throws Exception {
            mvc.perform(get("/documents/1")).andExpect(status().isOk());
            mvc.perform(get("/documents/3")).andExpect(status().isForbidden());
        }

        @Test
        @WithMockUser(username = "manager", roles = "MANAGER")
        void managerSeesAllDocuments() throws Exception {
            mvc.perform(get("/documents/4")).andExpect(status().isOk());
        }

        @Test
        @WithMockUser(username = "manager", roles = "MANAGER")
        void onlyOwnerCanRename() throws Exception {
            mvc.perform(post("/documents/1/rename").with(csrf()).param("title", "x"))
               .andExpect(status().isForbidden());
            mvc.perform(post("/documents/3/rename").with(csrf()).param("title", "Báo cáo phòng ban Q3"))
               .andExpect(redirectedUrl("/documents/3"));
        }

        @Test
        @WithMockUser(username = "manager", roles = "MANAGER")
        void securedDeleteRequiresAdmin() throws Exception {
            mvc.perform(post("/documents/3/delete").with(csrf())).andExpect(status().isForbidden());
        }

        @Test
        @WithMockUser(username = "admin", roles = "ADMIN")
        void adminCanDelete() throws Exception {
            Long id = documents.save("admin", "tạm").id();
            mvc.perform(post("/documents/" + id + "/delete").with(csrf())).andExpect(redirectedUrl("/documents"));
            assertThat(documents.findById(id)).isEmpty();
        }
    }

    @Nested
    class ViewTags {
        @Test
        @WithMockUser(username = "manager", roles = "MANAGER")
        void secAuthorizeUsesRoleHierarchy() throws Exception {
            mvc.perform(get("/user"))
               .andExpect(content().string(containsString("href=\"/manager\"")))
               .andExpect(content().string(not(containsString("href=\"/admin\">Admin"))));
        }
    }

    @Nested
    class Headers {
        @Test
        void securityHeadersArePresent() throws Exception {
            mvc.perform(get("/"))
               .andExpect(header().string("X-Frame-Options", "DENY"))
               .andExpect(header().string("X-Content-Type-Options", "nosniff"))
               .andExpect(header().string("Content-Security-Policy", containsString("default-src 'self'")))
               .andExpect(header().string("Referrer-Policy", "same-origin"))
               .andExpect(header().exists("Permissions-Policy"));
        }
    }

    @Nested
    class RestApiWithJwt {
        @Test
        void publicEndpointNeedsNoToken() throws Exception {
            mvc.perform(get("/api/public/hello")).andExpect(status().isOk());
        }

        @Test
        void missingTokenGivesJson401() throws Exception {
            mvc.perform(get("/api/me"))
               .andExpect(status().isUnauthorized())
               .andExpect(jsonPath("$.status").value(401));
        }

        @Test
        void fullFlow_getTokenWithBasicThenCallApi() throws Exception {
            String body = mvc.perform(post("/api/auth/token").with(httpBasic("user", "user123")))
                    .andExpect(status().isOk())
                    .andReturn().getResponse().getContentAsString();
            String token = json.readTree(body).get("access_token").asText();

            mvc.perform(get("/api/me").header("Authorization", "Bearer " + token))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.username").value("user"))
               .andExpect(jsonPath("$.roles[0]").value("ROLE_USER"));

            mvc.perform(get("/api/documents").header("Authorization", "Bearer " + token))
               .andExpect(jsonPath("$[*].owner", everyItem(is("user"))));
        }

        @Test
        void wrongBasicPasswordGives401() throws Exception {
            mvc.perform(post("/api/auth/token").with(httpBasic("user", "wrong")))
               .andExpect(status().isUnauthorized());
        }

        @Test
        void invalidTokenGives401() throws Exception {
            mvc.perform(get("/api/me").header("Authorization", "Bearer not.a.jwt"))
               .andExpect(status().isUnauthorized());
        }

        @Test
        void methodSecurityAppliesToJwtUsers() throws Exception {
            mvc.perform(get("/api/documents/3").with(jwt().jwt(j -> j.subject("user"))
                            .authorities(new SimpleGrantedAuthority("ROLE_USER"))))
               .andExpect(status().isForbidden())
               .andExpect(jsonPath("$.status").value(403));
        }

        @Test
        void deleteNeedsAdminRole() throws Exception {
            mvc.perform(delete("/api/documents/1").with(jwt().jwt(j -> j.subject("manager"))
                            .authorities(new SimpleGrantedAuthority("ROLE_MANAGER"))))
               .andExpect(status().isForbidden());
        }

        @Test
        void apiIsStatelessAndNeedsNoCsrf() throws Exception {
            mvc.perform(post("/api/documents").with(jwt().jwt(j -> j.subject("user"))
                            .authorities(new SimpleGrantedAuthority("ROLE_USER")))
                            .contentType("application/json").content("{\"title\":\"từ API\"}"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.owner").value("user"))
               .andExpect(request().sessionAttributeDoesNotExist("SPRING_SECURITY_CONTEXT"));
        }

        @Test
        void corsPreflightFromAllowedOrigin() throws Exception {
            mvc.perform(options("/api/documents")
                            .header("Origin", "http://localhost:3000")
                            .header("Access-Control-Request-Method", "GET"))
               .andExpect(status().isOk())
               .andExpect(header().string("Access-Control-Allow-Origin", "http://localhost:3000"));
            mvc.perform(options("/api/documents")
                            .header("Origin", "http://evil.example")
                            .header("Access-Control-Request-Method", "GET"))
               .andExpect(status().isForbidden());
        }
    }
}
