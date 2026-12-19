use fouine_core::{DetMap, RepoPath};
use fouine_rules::CompiledRulePack;
use fouine_worker::{ScanConfig, scan_workspace_in_memory};

fn assert_hit_lines(pack: &CompiledRulePack, path: &str, source: &str, rule: &str, lines: &[u32]) {
    let files = DetMap::from([(RepoPath::new(path).unwrap(), source.into())]);
    let output = scan_workspace_in_memory(&files, pack, &ScanConfig::default());
    let actual: Vec<_> = output
        .findings
        .iter()
        .filter(|finding| finding.rule_id.as_str() == rule)
        .map(|finding| finding.region.start_line)
        .collect();
    assert_eq!(actual, lines, "{path}: {rule}");
}

#[test]
fn php_raw_filtering_keeps_taint_and_integer_conversion_clears_it() {
    let pack = CompiledRulePack::builtin_default();
    let source = r#"<?php
function query($db) {
    $raw = filter_var($_GET["id"]);
    mysqli_query($db, "SELECT id FROM orders WHERE id = " . $raw);
    $number = intval($_GET["id"]);
    mysqli_query($db, "SELECT id FROM orders WHERE id = " . $number);
}
function run_from_terminal() {
    $line = readline();
    shell_exec($line);
    shell_exec("date");
}
"#;
    assert_hit_lines(&pack, "probe.php", source, "H-PHP-001", &[4]);
    assert_hit_lines(&pack, "probe.php", source, "H-PHP-002", &[10]);
}

#[test]
fn kotlin_path_normalization_keeps_taint_and_console_reads_are_sources() {
    let pack = CompiledRulePack::builtin_default();
    let source = r#"import java.io.File
import java.nio.file.Paths
fun runFromTerminal() {
    val line = readlnOrNull()
    Runtime.getRuntime().exec("run " + line)
}
@RestController
class PathsController {
    @GetMapping
    fun file(@RequestParam path: String) {
        val normalized = Paths.get(path).normalize().toString()
        File(normalized)
        File("/srv/static/info.txt")
    }
}
"#;
    assert_hit_lines(&pack, "Probe.kt", source, "H-KT-002", &[5]);
    assert_hit_lines(&pack, "Probe.kt", source, "H-KT-003", &[12]);
}

#[test]
fn native_file_reads_taint_the_buffer() {
    let pack = CompiledRulePack::builtin_default();
    let source = r#"#include <cstdio>
void read_path(FILE *input) {
    char text[1024] = {0};
    std::fread(text, 1, sizeof(text) - 1, input);
    fopen(text, "r");
    fopen("/srv/static/info.txt", "r");
}
"#;
    assert_hit_lines(&pack, "probe.cpp", source, "H-CPP-003", &[5]);
}

#[test]
fn ruby_cst_rules_consume_external_return_type_models() {
    let rule = r#"
rules:
  - id: local/ruby-cst-test
    languages: [ruby]
    concern: maintainability
    severity: WARNING
    message: Reads from a Ruby File instance.
    patterns:
      - pattern: $F.read()
      - metavariable-type:
          metavariable: $F
          type: File
"#;
    let pack = CompiledRulePack::compile_yaml_documents(&[
        (
            "ruby.fouine-models.yaml",
            include_str!("../../../rules/models/ruby.fouine-models.yaml"),
        ),
        ("probe.yaml", rule),
    ])
    .unwrap();
    let source = "file = File.new(\"audit.txt\")\nfile.read()\nvalue = \"text\"\nvalue.read()\n";
    assert_hit_lines(&pack, "probe.rb", source, "local/ruby-cst-test", &[2]);
}

#[test]
fn kotlin_cst_rules_follow_modeled_jdbc_return_types() {
    let rule = r#"
rules:
  - id: local/kotlin-cst-test
    languages: [kotlin]
    concern: maintainability
    severity: WARNING
    message: Calls a method on a JDBC Statement.
    patterns:
      - pattern: $S.execute($Q)
      - metavariable-type:
          metavariable: $S
          type: java.sql.Statement
"#;
    let pack = CompiledRulePack::compile_yaml_documents(&[
        (
            "kotlin.fouine-models.yaml",
            include_str!("../../../rules/models/kotlin.fouine-models.yaml"),
        ),
        ("probe.yaml", rule),
    ])
    .unwrap();
    let source = r#"import java.sql.DriverManager
fun probe() {
    val stmt = DriverManager.getConnection("jdbc:sample").createStatement()
    stmt.execute("SELECT id FROM orders")
    val unrelated = Example()
    unrelated.execute("operation")
}
"#;
    assert_hit_lines(&pack, "Probe.kt", source, "local/kotlin-cst-test", &[4]);
}

#[test]
fn go_rust_and_kotlin_framework_taint_models_flow() {
    let pack = CompiledRulePack::builtin_default();

    let go_src = r#"package main
import "github.com/gin-gonic/gin"
func handler(c *gin.Context) {
    next := c.QueryParam("next")
    c.Redirect(302, next)
    c.Redirect(302, "/home")
}
"#;
    assert_hit_lines(&pack, "handler.go", go_src, "H-GO-006", &[5]);

    let rust_src = r#"pub async fn read_user(Path(name): Path<String>) {
    let _ = tokio::fs::read_to_string(name).await;
    let _ = tokio::fs::read_to_string("/etc/hosts").await;
}
"#;
    assert_hit_lines(&pack, "handler.rs", rust_src, "H-RUST-003", &[2]);

    let kt_src = r#"@RestController
class DbController {
    @GetMapping
    fun run(db: SQLiteDatabase, @RequestParam q: String) {
        db.rawQuery("SELECT * FROM items WHERE k = " + q, null)
        db.rawQuery("SELECT * FROM items", null)
    }
}
"#;
    assert_hit_lines(&pack, "DbController.kt", kt_src, "H-KT-001", &[5]);
}

#[test]
fn archive_and_decoder_taint_models_flow_and_sanitize() {
    let pack = CompiledRulePack::builtin_default();

    let java_src = r#"import java.io.File;
import java.net.URLDecoder;
import javax.servlet.http.HttpServletRequest;
class DecodeController {
    void load(HttpServletRequest req) throws Exception {
        String raw = req.getParameter("f");
        String decoded = URLDecoder.decode(raw, "UTF-8");
        new File("/srv/" + decoded);
        String clean = FilenameUtils.getName(decoded);
        new File("/srv/" + clean);
    }
}
"#;
    assert_hit_lines(&pack, "DecodeController.java", java_src, "H-JAVA-003", &[8]);

    let php_src = r#"<?php
function q($db) {
    $raw = urldecode($_GET["id"]);
    mysqli_query($db, "SELECT id FROM users WHERE id = " . $raw);
    $safe = mysqli_real_escape_string($db, $_GET["id"]);
    mysqli_query($db, "SELECT id FROM users WHERE id = " . $safe);
}
"#;
    assert_hit_lines(&pack, "q.php", php_src, "H-PHP-001", &[4]);
}
