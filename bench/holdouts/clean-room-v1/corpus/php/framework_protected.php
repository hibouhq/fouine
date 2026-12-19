<?php

function framework_protected($query, $model, $payload) {
    $query->whereRaw('status = ?', ['active']);
    return $model->fill($payload);
}
?>
