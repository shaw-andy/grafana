DELETE FROM {{ .Ident .TeamTable }}
WHERE id = {{ .Arg .Command.ID }}
  AND org_id = {{ .Arg .Command.OrgID }}
  AND uid = {{ .Arg .Command.UID }}
