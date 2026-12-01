UPDATE {{ .Ident .OrgTable }}
SET version = version + 1
WHERE id = {{ .Arg .OrgID }}
