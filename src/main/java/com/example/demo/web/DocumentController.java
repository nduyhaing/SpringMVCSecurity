package com.example.demo.web;

import com.example.demo.document.DocumentService;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * Controller không tự kiểm tra quyền, mọi luật nằm ở DocumentService (method security).
 * Nếu bị từ chối, AccessDeniedException được chuyển tới trang /403.
 */
@Controller
@RequestMapping("/documents")
public class DocumentController {

    private final DocumentService documents;

    public DocumentController(DocumentService documents) {
        this.documents = documents;
    }

    @GetMapping
    public String list(Model model) {
        model.addAttribute("documents", documents.findAll());          // @PostFilter
        return "documents";
    }

    @GetMapping("/{id}")
    public String view(@PathVariable Long id, Model model) {
        model.addAttribute("document", documents.findById(id));        // @PostAuthorize
        return "document";
    }

    @PostMapping
    public String create(@RequestParam String title, Authentication authentication) {
        documents.create(authentication.getName(), title);              // @PreAuthorize + #owner
        return "redirect:/documents";
    }

    @PostMapping("/{id}/rename")
    public String rename(@PathVariable Long id, @RequestParam String title) {
        documents.rename(id, title);                                    // @PreAuthorize + bean
        return "redirect:/documents/" + id;
    }

    @PostMapping("/{id}/delete")
    public String delete(@PathVariable Long id) {
        documents.delete(id);                                           // @Secured
        return "redirect:/documents";
    }
}
