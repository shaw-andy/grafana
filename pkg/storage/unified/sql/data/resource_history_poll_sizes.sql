{{/* Select a bounded page of new history rows with each row's value byte size, so the poller can fetch bodies within a byte budget. */}}
SELECT
    {{ .Ident "resource_version" | .Into .Response.ResourceVersion }},
    COALESCE(OCTET_LENGTH({{ .Ident "value" }}), 0) AS {{ .Ident "size" | .Into .Response.Size }}
    FROM {{ .Ident "resource_history" }}
    WHERE 1 = 1
    AND {{ .Ident "group" }} = {{ .Arg .Group }}
    AND {{ .Ident "resource" }} = {{ .Arg .Resource }}
    AND {{ .Ident "resource_version" }} > {{ .Arg .SinceResourceVersion }}
    ORDER BY {{ .Ident "resource_version" }} ASC
    LIMIT {{ .Arg .Limit }}
;
