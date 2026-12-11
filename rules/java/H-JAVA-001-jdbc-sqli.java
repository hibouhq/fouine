package demo;

@RestController
public class SqliFixture {
    @GetMapping("/bad")
    public void bad(@RequestParam String id) {
        String sql = "SELECT * FROM users WHERE id = " + id;
        // ruleid: H-JAVA-001
        stmt.executeQuery(sql);
    }

    @GetMapping("/good")
    public void good(@RequestParam String raw) {
        String safeId = Integer.parseInt(raw);
        String sql = "SELECT * FROM users WHERE id = " + safeId;
        // ok: H-JAVA-001
        stmt.executeQuery(sql);
    }
}
