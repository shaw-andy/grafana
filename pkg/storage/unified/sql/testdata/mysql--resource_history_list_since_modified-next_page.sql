SELECT
    h.`namespace`,
    h.`group`,
    h.`resource`,
    h.`name`,
    h.`resource_version`,
    h.`action`,
    h.`value`
FROM `resource_history` AS h
WHERE
  h.`namespace` = 'ns'
  AND h.`group` = 'group'
  AND h.`resource` = 'res'
  AND h.`resource_version` > 10000 
  AND h.`resource_version` <= 20000 
  AND (
    h.`resource_version` < 15000
    OR (h.`resource_version` = 15000 AND h.`namespace` < 'ns')
    OR (h.`resource_version` = 15000 AND h.`namespace` = 'ns' AND h.`name` < 'name')
  )
  AND NOT EXISTS (
    SELECT 1 FROM `resource_history` AS n
    WHERE n.`namespace` = h.`namespace`
      AND n.`group` = h.`group`
      AND n.`resource` = h.`resource`
      AND n.`name` = h.`name`
      AND n.`resource_version` > h.`resource_version`
      AND n.`resource_version` <= 20000
  )
ORDER BY h.`resource_version` DESC, h.`namespace` DESC, h.`name` DESC
LIMIT 16
