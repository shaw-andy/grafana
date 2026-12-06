SELECT
    "resource_version",
    COALESCE(OCTET_LENGTH("value"), 0) AS "size"
    FROM "resource_history"
    WHERE 1 = 1
    AND "group" = 'group'
    AND "resource" = 'res'
    AND "resource_version" > 1234
    ORDER BY "resource_version" ASC
    LIMIT 100
;
