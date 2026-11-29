package com.example.demo.security;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.JdbcUserDetailsManager;
import org.springframework.stereotype.Service;

import javax.sql.DataSource;
import java.util.List;
import java.util.Map;

/**
 * FEATURE: UserDetailsService đọc user từ DB (JdbcUserDetailsManager, bảng users/authorities).
 * Thêm một lớp nữa: user sai mật khẩu quá nhiều lần thì trả về trạng thái "locked",
 * và Spring Security sẽ ném LockedException trước khi kiểm tra mật khẩu.
 */
@Service
public class AppUserService implements UserDetailsService {

    private final JdbcUserDetailsManager users;
    private final JdbcTemplate jdbc;
    private final PasswordEncoder encoder;
    private final LoginAttemptService loginAttempts;

    public AppUserService(DataSource dataSource, PasswordEncoder encoder, LoginAttemptService loginAttempts) {
        this.users = new JdbcUserDetailsManager(dataSource);
        this.jdbc = new JdbcTemplate(dataSource);
        this.encoder = encoder;
        this.loginAttempts = loginAttempts;
    }

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        UserDetails user = users.loadUserByUsername(username);
        if (loginAttempts.isBlocked(username)) {
            return User.withUserDetails(user).accountLocked(true).build();
        }
        return user;
    }

    public boolean exists(String username) {
        return users.userExists(username);
    }

    /** Đăng ký: mật khẩu luôn được mã hóa trước khi lưu. */
    public void register(String username, String rawPassword, String... roles) {
        if (exists(username)) {
            throw new IllegalArgumentException("Username đã tồn tại");
        }
        users.createUser(User.withUsername(username)
                .password(encoder.encode(rawPassword))
                .roles(roles)
                .build());
    }

    /** Đổi mật khẩu: bắt buộc nhập đúng mật khẩu cũ. */
    public void changePassword(String username, String oldPassword, String newPassword) {
        UserDetails current = users.loadUserByUsername(username);
        if (!encoder.matches(oldPassword, current.getPassword())) {
            throw new IllegalArgumentException("Mật khẩu cũ không đúng");
        }
        users.updateUser(User.withUserDetails(current).password(encoder.encode(newPassword)).build());
    }

    /** Admin bật/tắt tài khoản; tài khoản bị tắt sẽ gặp DisabledException khi đăng nhập. */
    public void setEnabled(String username, boolean enabled) {
        jdbc.update("update users set enabled = ? where username = ?", enabled, username);
    }

    public List<Map<String, Object>> listUsers() {
        return jdbc.queryForList("""
                select u.username, u.enabled, group_concat(a.authority separator ', ') as roles
                from users u left join authorities a on a.username = u.username
                group by u.username, u.enabled order by u.username
                """);
    }
}
