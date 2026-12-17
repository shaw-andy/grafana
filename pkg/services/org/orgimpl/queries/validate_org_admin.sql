SELECT id
FROM {{ .Ident .OrgUserTable }}
WHERE org_id = {{ .Arg .OrgID }}
  AND role = {{ .Arg .Role }}
ORDER BY id
{{ .SelectFor "UPDATE" }}
