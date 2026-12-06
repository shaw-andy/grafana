UPDATE {{ .Ident .TeamTable }}
SET name = {{ .Arg .Command.Name }},
    updated = {{ .Arg .Command.Updated }},
    email = {{ .Arg .Command.Email }},
    is_provisioned = {{ .Arg .Command.IsProvisioned }},
    external_uid = {{ .Arg .Command.ExternalUID }}
WHERE id = {{ .Arg .Command.ID }}
  AND org_id = {{ .Arg .Command.OrgID }}
  AND uid = {{ .Arg .Command.UID }}
{{ if .Command.HasPreviousUpdated }}
  AND updated = {{ .Arg .Command.PreviousUpdated }}
{{ end }}
