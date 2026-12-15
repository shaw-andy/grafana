SELECT p.id, p.uid
  FROM "grafana"."library_element" as p
  WHERE p.org_id = 1
    AND p.uid = 'xyz'
  ORDER BY p.id DESC
  LIMIT 1001
