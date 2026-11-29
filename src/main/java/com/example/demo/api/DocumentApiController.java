package com.example.demo.api;

import com.example.demo.document.Document;
import com.example.demo.document.DocumentService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * REST API dùng chung DocumentService với giao diện web, nên luật method security
 * áp dụng giống hệt cho user đăng nhập bằng JWT.
 */
@RestController
@RequestMapping("/api/documents")
public class DocumentApiController {

    private final DocumentService documents;

    public DocumentApiController(DocumentService documents) {
        this.documents = documents;
    }

    @GetMapping
    public List<Document> list() {
        return documents.findAll();
    }

    @GetMapping("/{id}")
    public Document get(@PathVariable Long id) {
        return documents.findById(id);
    }

    @PostMapping
    public Document create(@RequestBody Map<String, String> body, Authentication authentication) {
        return documents.create(authentication.getName(), body.get("title"));
    }

    /** DELETE bị chặn 2 lớp: URL (hasRole ADMIN trong apiChain) và @Secured trong service. */
    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(@PathVariable Long id) {
        documents.delete(id);
        return ResponseEntity.noContent().build();
    }
}
