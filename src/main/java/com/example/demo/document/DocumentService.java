package com.example.demo.document;

import jakarta.annotation.security.RolesAllowed;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.annotation.Secured;
import org.springframework.security.access.prepost.PostAuthorize;
import org.springframework.security.access.prepost.PostFilter;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * FEATURE: Phân quyền theo method, mỗi method minh họa một annotation.
 * Đây là lớp bảo vệ thứ hai: dù URL cấu hình sai hay được gọi từ REST API,
 * luật ở đây vẫn được áp dụng.
 */
@Service
public class DocumentService {

    private final DocumentRepository repository;

    public DocumentService(DocumentRepository repository) {
        this.repository = repository;
    }

    /** @PostFilter: lọc kết quả, mỗi người chỉ thấy tài liệu của mình (MANAGER/ADMIN thấy hết). */
    @PostFilter("filterObject.owner == authentication.name or hasRole('MANAGER')")
    public List<Document> findAll() {
        return repository.findAll();
    }

    /** @PostAuthorize: kiểm tra quyền SAU khi đã lấy dữ liệu (returnObject). */
    @PostAuthorize("returnObject.owner == authentication.name or hasRole('MANAGER')")
    public Document findById(Long id) {
        return repository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Không tìm thấy tài liệu"));
    }

    /** @PreAuthorize với tham số method: chỉ được tạo tài liệu đứng tên chính mình. */
    @PreAuthorize("hasRole('USER') and #owner == authentication.name")
    public Document create(String owner, String title) {
        return repository.save(owner, title);
    }

    /** @PreAuthorize gọi bean tự viết: chỉ owner mới được đổi tên. */
    @PreAuthorize("@documentSecurity.isOwner(#id, authentication)")
    public Document rename(Long id, String newTitle) {
        Document doc = repository.findById(id).orElseThrow();
        return repository.update(new Document(doc.id(), newTitle, doc.owner()));
    }

    /** @Secured: annotation kiểu cũ của Spring, chỉ kiểm tra role. */
    @Secured("ROLE_ADMIN")
    public void delete(Long id) {
        repository.delete(id);
    }

    /** @RolesAllowed (JSR-250): ADMIN cũng gọi được nhờ role hierarchy. */
    @RolesAllowed("MANAGER")
    public Map<String, Long> countByOwner() {
        Map<String, Long> result = new TreeMap<>();
        repository.findAll().forEach(d -> result.merge(d.owner(), 1L, Long::sum));
        return result;
    }
}
