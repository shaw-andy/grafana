UPDATE
  "secret_data_key"
SET
  "encrypted_data" = '[110 101 119]',
  "updated" = '2025-01-01 00:00:00 +0000 UTC'
WHERE "namespace" = 'ns' AND
  "uid" = 'abc123' AND
  "encrypted_data" = '[111 108 100]'
;
