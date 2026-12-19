<?php

function check_php($ch, $data, $arr, $code) {
    // ruleid: H-PHP-007
    $obj = unserialize($data);
    // ok: H-PHP-007
    $safe_obj = unserialize($data, ['allowed_classes' => false]);
    // ruleid: H-PHP-007
    $default_options = unserialize($data, []);
    // ruleid: H-PHP-007
    $legacy_options = unserialize($data, array());
    // ruleid: H-PHP-007
    $unrestricted = unserialize($data, ["allowed_classes" => true]);
    // ruleid: H-PHP-007
    $unrestricted_legacy = unserialize($data, array('allowed_classes' => true));
    // ruleid: H-PHP-007
    $with_depth = unserialize($data, ['max_depth' => 16, 'allowed_classes' => true]);
    // ok: H-PHP-007
    $disallow_objects = unserialize($data, ['allowed_classes' => []]);
    // ok: H-PHP-007
    $allowed_objects = unserialize($data, ['allowed_classes' => [Report::class]]);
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
    // ruleid: H-PHP-010
    extract($arr, EXTR_OVERWRITE);
    // ruleid: H-PHP-010
    extract($arr, 0);
    // ok: H-PHP-010
    extract($arr, EXTR_SKIP);
    // ok: H-PHP-010
    extract($arr, EXTR_PREFIX_ALL, 'data');

    // ruleid: H-PHP-011
    eval($code);
}
?>
