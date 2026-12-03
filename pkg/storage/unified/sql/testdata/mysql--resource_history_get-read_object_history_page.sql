SELECT
  `guid`,
  `resource_version`,
  `namespace`,
  `group`,
  `resource`,
  `name`,
  `folder`,
  `value`
FROM `resource_history`
WHERE 1 = 1
  AND `namespace` = 'nn'
  AND `group`     = 'gg'
  AND `resource`  = 'rr'
  AND `name`      = 'name'
  AND `resource_version` < 123456
ORDER BY resource_version DESC
LIMIT 51
