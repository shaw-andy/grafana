UPDATE {{ .Ident .OrgTable }}
SET {{ .Ident "version" }} = {{ .Ident "version" }}
WHERE {{ .Ident "id" }} = {{ .Arg .OrgID }}
