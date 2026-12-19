<?php

function holdout_bad($ch, $raw, $expr) {
    $obj = unserialize($raw);
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
    eval($expr);
    return $obj;
}
?>
