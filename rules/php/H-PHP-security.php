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

function check_laravel($query, $model, $sql, $payload) {
    // ruleid: H-PHP-012
    DB::raw($sql);
    // ruleid: H-PHP-012
    $query->whereRaw($sql);
    // ok: H-PHP-012
    DB::raw('COUNT(*) AS total');
    // ok: H-PHP-012
    $query->whereRaw('status = ?', ['active']);

    // ruleid: H-PHP-013
    Model::unguard();
    // ruleid: H-PHP-013
    $model->forceFill($payload);
    // ok: H-PHP-013
    $model->fill($payload);
}

function check_curl_and_session($ch) {
    // ruleid: H-PHP-014
    curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);
    // ruleid: H-PHP-014
    curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, false);
    // ok: H-PHP-014
    curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);

    // ruleid: H-PHP-015
    ini_set("session.cookie_httponly", "0");
    // ruleid: H-PHP-015
    ini_set('session.cookie_httponly', 0);
    // ok: H-PHP-015
    ini_set('session.cookie_httponly', '1');

    // ruleid: H-PHP-016
    JWT::encode($data, '', 'none');
    // ruleid: H-PHP-016
    new Key('', "none");
    // ok: H-PHP-016
    JWT::encode($data, $k, 'HS256');

    // ruleid: H-PHP-017
    simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NOENT);
    // ruleid: H-PHP-017
    $dom->loadXML($xml, LIBXML_NOENT);
    // ok: H-PHP-017
    $dom->loadXML($xml, LIBXML_NONET);

    // ruleid: H-PHP-018
    ini_set("session.cookie_secure", "0");
    // ok: H-PHP-018
    ini_set("session.cookie_secure", "1");
}
?>
