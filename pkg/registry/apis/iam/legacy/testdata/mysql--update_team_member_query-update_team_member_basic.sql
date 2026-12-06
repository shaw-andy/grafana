UPDATE `grafana`.`team_member`
SET permission = 'Admin',
    updated = '2023-01-01 12:00:00'
WHERE org_id = 1
  AND uid = 'team-member-1'
