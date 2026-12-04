UPDATE `test_schema`.`server_lock`
SET version = version + 1
WHERE operation_uid = 'test-operation';
