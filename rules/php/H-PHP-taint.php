<?php

function unsafe_sql($conn) {
    $id = $_GET["id"];
    $sql = "SELECT * FROM users WHERE id = " . $id;
    // ruleid: H-PHP-001
    mysqli_query($conn, $sql);
}

function safe_sql($conn) {
    $id = intval($_GET["id"]);
    $sql = "SELECT * FROM users WHERE id = " . $id;
    // ok: H-PHP-001
    mysqli_query($conn, $sql);
}

function unsafe_cmd() {
    $host = $_POST["host"];
    // ruleid: H-PHP-002
    shell_exec("ping -c 1 " . $host);
}

function safe_cmd() {
    $host = escapeshellarg($_POST["host"]);
    // ok: H-PHP-002
    shell_exec("ping -c 1 " . $host);
}

function unsafe_read() {
    $file = $_GET["file"];
    // ruleid: H-PHP-003
    return file_get_contents("/srv/docs/" . $file);
}

function safe_read() {
    $file = basename($_GET["file"]);
    // ok: H-PHP-003
    return file_get_contents("/srv/docs/" . $file);
}

function unsafe_deser() {
    $raw = $_COOKIE["session"];
    // ruleid: H-PHP-005
    return unserialize($raw);
}
?>
