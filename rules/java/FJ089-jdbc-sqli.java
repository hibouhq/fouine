package demo;

@RestController
public class SqliFixture {
    @GetMapping("/bad")
    public void bad(@RequestParam String id) {
        String sql = "SELECT * FROM users WHERE id = " + id;
        // ruleid: FJ089
        stmt.executeQuery(sql);
    }

    @GetMapping("/good")
    public void good(@RequestParam String raw) {
        String safeId = Integer.parseInt(raw);
        String sql = "SELECT * FROM users WHERE id = " + safeId;
        // ok: FJ089
        stmt.executeQuery(sql);
    }
}
