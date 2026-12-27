LOAD 'credcheck';
SET credcheck.password_min_upper To 4;
CREATE USER aaa PASSWORD 'DuMmY4P';
-- must return an error
ALTER ROLE aaa PASSWORD 'DummY2';
SET credcheck.superuser_nocheck TO on;
-- no error
ALTER ROLE aaa PASSWORD 'DummY2';
DROP ROLE aaa;
-- a role that is not superuser is still checked, also when it is temporarily
-- elevated to set the expiration date of its own password
SET credcheck.password_valid_until TO 30;
CREATE USER bbb;
SET ROLE bbb;
ALTER ROLE bbb PASSWORD 'DummY2';
RESET ROLE;
DROP ROLE bbb;
