package com.example.demo.security;

import org.springframework.stereotype.Service;

import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

/**
 * FEATURE: Chống brute-force: sai mật khẩu MAX_ATTEMPTS lần liên tiếp thì khóa tài khoản
 * cho đến khi admin mở khóa. Bản demo lưu trong bộ nhớ; thực tế nên lưu DB/Redis kèm thời hạn khóa.
 */
@Service
public class LoginAttemptService {

    public static final int MAX_ATTEMPTS = 3;

    private final Map<String, Integer> failures = new ConcurrentHashMap<>();

    public void loginFailed(String username) {
        failures.merge(key(username), 1, Integer::sum);
    }

    public void loginSucceeded(String username) {
        failures.remove(key(username));
    }

    public boolean isBlocked(String username) {
        return failures.getOrDefault(key(username), 0) >= MAX_ATTEMPTS;
    }

    public void unlock(String username) {
        failures.remove(key(username));
    }

    public Set<String> blockedUsers() {
        return failures.entrySet().stream()
                .filter(e -> e.getValue() >= MAX_ATTEMPTS)
                .map(Map.Entry::getKey)
                .collect(Collectors.toSet());
    }

    private static String key(String username) {
        return username == null ? "" : username.toLowerCase();
    }
}
