<?php

function framework_exposed($query, $model, $expr, $payload) {
    $query->whereRaw($expr);
    Model::unguard();
    return $model->forceFill($payload);
}
?>
