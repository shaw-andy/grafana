UPDATE
  {{ .Ident "secret_data_key" }}
SET
  {{ .Ident "encrypted_data" }} = {{ .Arg .EncryptedData }},
  {{ .Ident "updated" }} = {{ .Arg .Updated }}
WHERE {{ .Ident "namespace" }} = {{ .Arg .Namespace }} AND
  {{ .Ident "uid" }} = {{ .Arg .UID }} AND
  {{ .Ident "encrypted_data" }} = {{ .Arg .PreviousEncryptedData }}
;
