UPDATE {{ .Ident .TeamMemberTable }}
SET permission = {{ .Arg .Command.Permission }},
    updated = {{ .Arg .Command.Updated }}
WHERE org_id = {{ .Arg .Command.OrgID }}
  AND uid = {{ .Arg .Command.UID }}
