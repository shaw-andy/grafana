UPDATE {{ .Ident .OrgTable }}
SET version = version
WHERE id = {{ .Arg .OrgID }}
