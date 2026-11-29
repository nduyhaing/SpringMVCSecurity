package com.example.demo.document;

import org.springframework.stereotype.Repository;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/** Kho dữ liệu trong bộ nhớ (demo), không có kiểm tra bảo mật nào ở tầng này. */
@Repository
public class DocumentRepository {

    private final Map<Long, Document> store = new ConcurrentHashMap<>();
    private final AtomicLong sequence = new AtomicLong();

    public DocumentRepository() {
        save("user", "Kế hoạch học Spring Security");
        save("user", "Ghi chú cá nhân của user");
        save("manager", "Báo cáo phòng ban Q3");
        save("admin", "Cấu hình hệ thống (mật)");
    }

    public Document save(String owner, String title) {
        long id = sequence.incrementAndGet();
        Document doc = new Document(id, title, owner);
        store.put(id, doc);
        return doc;
    }

    public Document update(Document doc) {
        store.put(doc.id(), doc);
        return doc;
    }

    public Optional<Document> findById(Long id) {
        return Optional.ofNullable(store.get(id));
    }

    /** Trả về list có thể sửa được, vì @PostFilter sẽ xóa phần tử trực tiếp trên list này. */
    public List<Document> findAll() {
        List<Document> all = new ArrayList<>(store.values());
        all.sort(Comparator.comparing(Document::id));
        return all;
    }

    public void delete(Long id) {
        store.remove(id);
    }
}
