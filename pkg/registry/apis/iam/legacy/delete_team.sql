DELETE FROM {{ .Ident .TeamTable }}
WHERE org_id = {{ .Arg .Command.OrgID }}
  AND id = {{ .Arg .Command.ID }}
  AND uid = {{ .Arg .Command.UID }}
