package com.example.demo.web;

import com.example.demo.document.DocumentService;
import jakarta.servlet.http.HttpSession;
import org.springframework.security.authentication.RememberMeAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class PageController {

    private final DocumentService documents;

    public PageController(DocumentService documents) {
        this.documents = documents;
    }

    @GetMapping("/")
    public String home() {
        return "home";
    }

    @GetMapping("/login")
    public String login() {
        return "login";
    }

    @GetMapping("/403")
    public String accessDenied() {
        return "403";
    }

    /**
     * FEATURE: Lấy thông tin user đang đăng nhập:
     *  - @AuthenticationPrincipal  -> đối tượng UserDetails
     *  - Authentication            -> authorities, loại xác thực (form hay remember-me)
     */
    @GetMapping("/user")
    public String user(@AuthenticationPrincipal UserDetails principal, Authentication authentication,
                       HttpSession session, Model model) {
        model.addAttribute("username", principal.getUsername());
        model.addAttribute("authorities", authentication.getAuthorities());
        model.addAttribute("authType", authentication.getClass().getSimpleName());
        model.addAttribute("rememberMe", authentication instanceof RememberMeAuthenticationToken);
        model.addAttribute("sessionId", session.getId());
        return "user";
    }

    @GetMapping("/manager")
    public String manager(Model model) {
        model.addAttribute("stats", documents.countByOwner());   // @RolesAllowed("MANAGER")
        return "manager";
    }
}
