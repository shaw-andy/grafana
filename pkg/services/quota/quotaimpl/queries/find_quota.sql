SELECT id
FROM {{ .Ident .QuotaTable }}
WHERE target = {{ .Arg .Target }}
  AND user_id = {{ .Arg .UserID }}
  AND org_id = {{ .Arg .OrgID }}
