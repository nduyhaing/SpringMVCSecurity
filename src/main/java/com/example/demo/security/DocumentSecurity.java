package com.example.demo.security;

import com.example.demo.document.DocumentRepository;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

/**
 * FEATURE: Bean tự viết gọi được trong biểu thức SpEL:
 *   @PreAuthorize("@documentSecurity.isOwner(#id, authentication)")
 * Dùng khi luật phân quyền phức tạp, cần đọc dữ liệu (owner của tài liệu).
 */
@Component("documentSecurity")
public class DocumentSecurity {

    private final DocumentRepository repository;

    public DocumentSecurity(DocumentRepository repository) {
        this.repository = repository;
    }

    public boolean isOwner(Long id, Authentication authentication) {
        return repository.findById(id)
                .map(doc -> doc.owner().equalsIgnoreCase(authentication.getName()))
                .orElse(false);
    }
}
