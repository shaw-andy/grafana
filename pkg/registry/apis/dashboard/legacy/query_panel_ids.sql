SELECT p.id, p.uid
  FROM {{ .Ident .LibraryElementTable }} as p
  WHERE p.org_id = {{ .Arg .Query.OrgID }}
  {{ if .Query.LastID }}
    AND p.id < {{ .Arg .Query.LastID }}
  {{ end }}
  {{ if .Query.UID }}
    AND p.uid = {{ .Arg .Query.UID }}
  {{ end }}
  ORDER BY p.id DESC
  {{ if .Query.Limit }}
  LIMIT {{ .Arg .Query.Limit }}
  {{ end }}
