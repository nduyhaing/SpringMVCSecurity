package com.example.demo.web;

import com.example.demo.security.AppUserService;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/** FEATURE: Đăng ký tài khoản và đổi mật khẩu. */
@Controller
public class AccountController {

    private final AppUserService users;

    public AccountController(AppUserService users) {
        this.users = users;
    }

    @GetMapping("/register")
    public String registerForm() {
        return "register";
    }

    @PostMapping("/register")
    public String register(@RequestParam String username, @RequestParam String password,
                           @RequestParam String confirm, Model model, RedirectAttributes redirect) {
        String error = null;
        if (!username.matches("[A-Za-z0-9_]{3,20}")) {
            error = "Username gồm 3-20 ký tự chữ, số hoặc _";
        } else if (password.length() < 6) {
            error = "Mật khẩu tối thiểu 6 ký tự";
        } else if (!password.equals(confirm)) {
            error = "Mật khẩu nhập lại không khớp";
        } else if (users.exists(username)) {
            error = "Username đã tồn tại";
        }
        if (error != null) {
            model.addAttribute("error", error);
            model.addAttribute("username", username);
            return "register";
        }
        users.register(username, password, "USER");
        redirect.addAttribute("registered", "");
        return "redirect:/login";
    }

    @GetMapping("/user/password")
    public String passwordForm() {
        return "password";
    }

    @PostMapping("/user/password")
    public String changePassword(Authentication authentication, @RequestParam String oldPassword,
                                 @RequestParam String newPassword, Model model) {
        if (newPassword.length() < 6) {
            model.addAttribute("error", "Mật khẩu mới tối thiểu 6 ký tự");
            return "password";
        }
        try {
            users.changePassword(authentication.getName(), oldPassword, newPassword);
            model.addAttribute("message", "Đổi mật khẩu thành công");
        } catch (IllegalArgumentException e) {
            model.addAttribute("error", e.getMessage());
        }
        return "password";
    }
}
