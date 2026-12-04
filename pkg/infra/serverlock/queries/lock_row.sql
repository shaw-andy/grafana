UPDATE {{ .Ident .ServerLockTable }}
SET version = version + 1
WHERE operation_uid = {{ .Arg .OperationUID }};
