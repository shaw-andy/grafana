DELETE FROM {{ .Ident .SessionTable }}
WHERE user_id = {{ .Arg .UserID }}
