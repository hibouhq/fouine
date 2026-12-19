<?php

function check_php($ch, $data, $arr, $code) {
    // ruleid: H-PHP-007
    $obj = unserialize($data);
    // ok: H-PHP-007
    $safe_obj = unserialize($data, ['allowed_classes' => false]);
    // ok: H-PHP-007
    $decoded = json_decode($data, true);

    // ruleid: H-PHP-008
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
    // ruleid: H-PHP-008
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, 0);
    // ok: H-PHP-008
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);

    // ruleid: H-PHP-009
    $h1 = md5($data);
    // ruleid: H-PHP-009
    $h2 = sha1($data);
    // ok: H-PHP-009
    $h3 = hash('sha256', $data);

    // ruleid: H-PHP-010
    extract($arr);
    // ok: H-PHP-010
    extract($arr, EXTR_SKIP);

    // ruleid: H-PHP-011
    eval($code);
}
?>
