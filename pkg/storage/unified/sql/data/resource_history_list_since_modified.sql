{{/*
  Returns one page of the latest history row per (namespace, name) changed in (SinceRv, LatestRv].
  Older versions are filtered out before their value is returned, and the page is bounded by Limit
  and continued with a (resource_version, namespace, name) keyset cursor.
*/}}
SELECT
    h.{{.Ident "namespace"}},
    h.{{.Ident "group"}},
    h.{{.Ident "resource"}},
    h.{{.Ident "name"}},
    h.{{.Ident "resource_version"}},
    h.{{.Ident "action"}},
    h.{{.Ident "value"}}
FROM {{.Ident "resource_history"}} AS h
WHERE
  {{ if .Namespace }}h.{{.Ident "namespace" }} = {{.Arg .Namespace }}
  AND {{ end }}h.{{.Ident "group" }} = {{.Arg .Group }}
  AND h.{{.Ident "resource" }} = {{.Arg .Resource }}
  AND h.{{.Ident "resource_version" }} > {{.Arg .SinceRv }} {{/* needs to exclude SinceRv */}}
  AND h.{{.Ident "resource_version" }} <= {{.Arg .LatestRv }} {{/* needs to include LatestRv */}}
  {{ if gt .CursorRv 0 }}
  AND (
    h.{{.Ident "resource_version" }} < {{.Arg .CursorRv }}
    OR (h.{{.Ident "resource_version" }} = {{.Arg .CursorRv }} AND h.{{.Ident "namespace" }} < {{.Arg .CursorNamespace }})
    OR (h.{{.Ident "resource_version" }} = {{.Arg .CursorRv }} AND h.{{.Ident "namespace" }} = {{.Arg .CursorNamespace }} AND h.{{.Ident "name" }} < {{.Arg .CursorName }})
  )
  {{ end }}
  AND NOT EXISTS (
    SELECT 1 FROM {{.Ident "resource_history"}} AS n
    WHERE n.{{.Ident "namespace" }} = h.{{.Ident "namespace" }}
      AND n.{{.Ident "group" }} = h.{{.Ident "group" }}
      AND n.{{.Ident "resource" }} = h.{{.Ident "resource" }}
      AND n.{{.Ident "name" }} = h.{{.Ident "name" }}
      AND n.{{.Ident "resource_version" }} > h.{{.Ident "resource_version" }}
      AND n.{{.Ident "resource_version" }} <= {{.Arg .LatestRv }}
  )
ORDER BY h.{{.Ident "resource_version" }} DESC, h.{{.Ident "namespace" }} DESC, h.{{.Ident "name" }} DESC
LIMIT {{.Arg .Limit }}
