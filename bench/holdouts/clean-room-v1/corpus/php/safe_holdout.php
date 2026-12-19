<?php

function holdout_safe($ch, $raw) {
    $obj = json_decode($raw, true);
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
    return $obj;
}
?>
