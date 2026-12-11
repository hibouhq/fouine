package demo.web

import java.io.File
import java.sql.Statement

@RestController
class OrderController {
    @GetMapping
    fun unsafeSql(@RequestParam id: String, stmt: Statement) {
        val sql = "SELECT * FROM orders WHERE id = '$id'"
        // ruleid: H-KT-001
        stmt.executeQuery(sql)
    }

    @GetMapping
    fun safeSql(@RequestParam id: String, stmt: Statement) {
        val safeId = id.toInt()
        val sql = "SELECT * FROM orders WHERE id = $safeId"
        // ok: H-KT-001
        stmt.executeQuery(sql)
    }

    @GetMapping
    fun unsafeCmd(@RequestParam host: String) {
        // ruleid: H-KT-002
        Runtime.getRuntime().exec("ping " + host)
    }

    @GetMapping
    fun unsafeFile(@RequestParam name: String): File {
        // ruleid: H-KT-003
        return File("/srv/uploads/" + name)
    }
}
