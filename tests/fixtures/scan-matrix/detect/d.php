<?php
// @id: d-php
// @name: d php
// @severity: high
$b=@file_get_contents("http://".getenv('CERT_X_GEN_TARGET_HOST').":".getenv('CERT_X_GEN_TARGET_PORT')."/debug", false, stream_context_create(['http'=>['ignore_errors'=>true]]));
echo strpos($b,'CXG-MARKER')!==false ? '[{"title":"debug page","severity":"high","description":"marker"}]' : '[]';
