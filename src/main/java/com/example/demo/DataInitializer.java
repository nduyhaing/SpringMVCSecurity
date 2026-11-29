package com.example.demo;

import com.example.demo.security.AppUserService;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

/** Tạo sẵn các tài khoản demo khi khởi động. */
@Component
public class DataInitializer implements ApplicationRunner {

    private final AppUserService users;

    public DataInitializer(AppUserService users) {
        this.users = users;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (users.exists("admin")) {
            return;
        }
        users.register("user", "user123", "USER");
        users.register("manager", "manager123", "MANAGER");  // có cả quyền USER nhờ role hierarchy
        users.register("admin", "admin123", "ADMIN");        // có cả quyền MANAGER và USER
        users.register("bob", "bob123", "USER");
        users.setEnabled("bob", false);                      // tài khoản bị vô hiệu hóa
    }
}
