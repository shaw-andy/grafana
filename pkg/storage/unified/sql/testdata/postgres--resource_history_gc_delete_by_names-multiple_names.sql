DELETE FROM "resource_history"
WHERE "group" = 'group'
  AND "resource" = 'res'
  AND (("namespace" = 'ns1' AND "name" = 'name1' AND "resource_version" <= 1000) OR ("namespace" = 'ns2' AND "name" = 'name2' AND "resource_version" <= 2000))
  AND NOT EXISTS (
    SELECT 1 FROM "resource" r
    WHERE r."namespace" = "resource_history"."namespace"
      AND r."group" = "resource_history"."group"
      AND r."resource" = "resource_history"."resource"
      AND r."name" = "resource_history"."name"
  );
