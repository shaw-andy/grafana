{{/* Find deleted resources whose newest delete was made before the cutoff timestamp. */}}
{{/* An older delete followed by a restore and a newer delete must not make the name eligible. */}}
SELECT DISTINCT {{ .Ident "namespace" | .Into .Response.Namespace }},
                {{ .Ident "name" | .Into .Response.Name }},
                {{ .Ident "resource_version" | .Into .Response.ResourceVersion }}
FROM {{ .Ident "resource_history" }} h
WHERE h.{{ .Ident "group" }} = {{ .Arg .Group }}
  AND h.{{ .Ident "resource" }} = {{ .Arg .Resource }}
  AND h.{{ .Ident "action" }} = 3
  AND h.{{ .Ident "resource_version" }} < {{ .Arg .CutoffTimestamp }}
  AND NOT EXISTS (
    SELECT 1 FROM {{ .Ident "resource_history" }} newer
    WHERE newer.{{ .Ident "namespace" }} = h.{{ .Ident "namespace" }}
      AND newer.{{ .Ident "group" }} = h.{{ .Ident "group" }}
      AND newer.{{ .Ident "resource" }} = h.{{ .Ident "resource" }}
      AND newer.{{ .Ident "name" }} = h.{{ .Ident "name" }}
      AND newer.{{ .Ident "action" }} = 3
      AND newer.{{ .Ident "resource_version" }} > h.{{ .Ident "resource_version" }}
  )
  AND NOT EXISTS (
    SELECT 1 FROM {{ .Ident "resource" }} r
    WHERE r.{{ .Ident "namespace" }} = h.{{ .Ident "namespace" }}
      AND r.{{ .Ident "group" }} = h.{{ .Ident "group" }}
      AND r.{{ .Ident "resource" }} = h.{{ .Ident "resource" }}
      AND r.{{ .Ident "name" }} = h.{{ .Ident "name" }}
  )
LIMIT {{ .Arg .BatchSize }};
