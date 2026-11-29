package com.example.demo.web;

import com.example.demo.security.AppUserService;
import com.example.demo.security.LoginAttemptService;
import org.springframework.security.core.session.SessionInformation;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.util.ArrayList;
import java.util.List;

/** Trang quản trị: chỉ ADMIN (đã chặn ở URL /admin/**). */
@Controller
@RequestMapping("/admin")
public class AdminController {

    private final AppUserService users;
    private final LoginAttemptService loginAttempts;
    private final SessionRegistry sessionRegistry;

    public AdminController(AppUserService users, LoginAttemptService loginAttempts, SessionRegistry sessionRegistry) {
        this.users = users;
        this.loginAttempts = loginAttempts;
        this.sessionRegistry = sessionRegistry;
    }

    public record ActiveSession(String username, String sessionId, java.util.Date lastRequest) {
    }

    @GetMapping
    public String dashboard(Model model) {
        model.addAttribute("users", users.listUsers());
        model.addAttribute("blocked", loginAttempts.blockedUsers());
        model.addAttribute("sessions", activeSessions());
        return "admin";
    }

    /** FEATURE: Vô hiệu hóa / kích hoạt tài khoản. */
    @PostMapping("/users/{username}/enabled")
    public String setEnabled(@PathVariable String username, @RequestParam boolean enabled) {
        users.setEnabled(username, enabled);
        return "redirect:/admin";
    }

    /** FEATURE: Mở khóa tài khoản bị khóa vì sai mật khẩu nhiều lần. */
    @PostMapping("/users/{username}/unlock")
    public String unlock(@PathVariable String username) {
        loginAttempts.unlock(username);
        return "redirect:/admin";
    }

    /** FEATURE: Đá một session ra (user sẽ bị chuyển về /login?expired ở request kế tiếp). */
    @PostMapping("/sessions/expire")
    public String expire(@RequestParam String sessionId) {
        SessionInformation info = sessionRegistry.getSessionInformation(sessionId);
        if (info != null) {
            info.expireNow();
        }
        return "redirect:/admin";
    }

    private List<ActiveSession> activeSessions() {
        List<ActiveSession> result = new ArrayList<>();
        for (Object principal : sessionRegistry.getAllPrincipals()) {
            String name = principal instanceof UserDetails ud ? ud.getUsername() : principal.toString();
            for (SessionInformation s : sessionRegistry.getAllSessions(principal, false)) {
                result.add(new ActiveSession(name, s.getSessionId(), s.getLastRequest()));
            }
        }
        return result;
    }
}
