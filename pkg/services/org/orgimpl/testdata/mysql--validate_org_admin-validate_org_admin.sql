SELECT id
FROM `test_schema`.`org_user`
WHERE org_id = 7
  AND role = 'Admin'
ORDER BY id
FOR UPDATE
