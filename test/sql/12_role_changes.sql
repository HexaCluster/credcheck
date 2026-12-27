LOAD 'credcheck';

-- The superuser running the tests is not necessarily named postgres.
SELECT current_user AS superuser \gset

SET credcheck.password_min_length = 8;

--
-- Issue #89: credcheck.disallow_change_password must only block a password
-- change, not every ALTER ROLE.
--
CREATE USER issue89 PASSWORD 'Iss89PassWORD!';
SET credcheck.disallow_change_password TO on;
ALTER USER issue89 PASSWORD 'Iss89NewWORD!';          -- error
ALTER USER issue89 PASSWORD NULL;                     -- error, also a change
ALTER USER issue89 CONNECTION LIMIT 5;                -- allowed
ALTER USER issue89 BYPASSRLS;                         -- allowed
SELECT rolconnlimit, rolbypassrls FROM pg_roles WHERE rolname = 'issue89';
RESET credcheck.disallow_change_password;
DROP USER issue89;

--
-- Issue #90: a forced password change must not be lifted by an ALTER ROLE on
-- another role, nor by a password change that is rolled back.
--
SET credcheck.password_change_first_login = true;
CREATE USER issue90 PASSWORD 'Iss90PassWORD!';
RESET credcheck.password_change_first_login;
CREATE USER issue90_other PASSWORD 'Iss90OtherWORD!';
\c - issue90
SELECT 1;                                             -- error, must change first
ALTER USER issue90_other PASSWORD 'Iss90Bypass1!';    -- error, not its own role
SELECT 1;                                             -- error, still forced
ALTER USER issue90 CONNECTION LIMIT 3;                -- error, not a password change
ALTER USER issue90 PASSWORD NULL;                     -- error, not a password change
BEGIN;
ALTER USER issue90 PASSWORD 'Iss90Rolled1!';
SELECT 1;                                             -- error, change not committed
ROLLBACK;
SELECT 1;                                             -- error, change rolled back
BEGIN;
SAVEPOINT s1;
ALTER USER issue90 PASSWORD 'Iss90Rolled2!';
ROLLBACK TO s1;
COMMIT;
SELECT 1;                                             -- error, rolled back to the savepoint
ALTER USER issue90 PASSWORD 'Iss90Changed1!';         -- the real change
SELECT 1 AS after_password_change;
\c - :superuser
SELECT count(*) FROM pg_catalog.pg_db_role_setting
  WHERE setrole = 'issue90'::regrole
    AND 'credcheck_internal.force_change_password=true' = ANY(setconfig);
DROP USER issue90;
DROP USER issue90_other;

--
-- Issue #105: a forced password change must not be lifted by changing the
-- password of a group role after SET ROLE.
--
SELECT current_user AS issue105_admin \gset
SET credcheck.password_change_first_login = true;
CREATE USER issue105 PASSWORD 'Iss105PassWORD!';
RESET credcheck.password_change_first_login;
CREATE ROLE issue105_group;
GRANT issue105_group TO issue105;
\c - issue105
SET ROLE issue105_group;
ALTER ROLE issue105_group PASSWORD 'Iss105Group1!';     -- error, not the login role
RESET ROLE;
SELECT 1;                                             -- error, still forced
ALTER USER issue105 PASSWORD 'Iss105Changed1!';        -- the real change
SELECT 1 AS after_password_change;
\c - :issue105_admin
DROP USER issue105;
DROP ROLE issue105_group;

--
-- Issue #93: the password history must not be dropped by a DROP ROLE that
-- fails, and must not be written by a CREATE/ALTER ROLE that fails.
--
SELECT pg_password_history_reset();
CREATE USER issue93 PASSWORD 'Iss93PassWORD!';
ALTER USER issue93 SET credcheck.password_reuse_history = 2;
SET credcheck.password_reuse_history = 2;
ALTER USER issue93 PASSWORD 'Iss93PassWORD!';         -- error, reuse
CREATE USER issue93_victim PASSWORD 'Iss93Victim1!';
\c - issue93
ALTER USER issue93 PASSWORD 'Iss93PassWORD!';         -- error, reuse
-- The wording of the permission errors depends on the PostgreSQL version:
-- report only the SQLSTATE (42501, insufficient_privilege).
DO $$ BEGIN DROP USER issue93;
EXCEPTION WHEN OTHERS THEN RAISE NOTICE 'DROP USER: %', SQLSTATE; END $$;
ALTER USER issue93 PASSWORD 'Iss93PassWORD!';         -- still an error
-- failing statements on another role must not touch its history
DO $$ BEGIN CREATE USER issue93_victim PASSWORD 'Iss93Poison1!';
EXCEPTION WHEN OTHERS THEN RAISE NOTICE 'CREATE USER: %', SQLSTATE; END $$;
DO $$ BEGIN ALTER USER issue93_victim PASSWORD 'Iss93Poison2!';
EXCEPTION WHEN OTHERS THEN RAISE NOTICE 'ALTER USER: %', SQLSTATE; END $$;
\c - :superuser
SELECT rolename, count(*) FROM pg_password_history
  WHERE rolename LIKE 'issue93%' GROUP BY rolename ORDER BY rolename;
-- a failing DROP ROLE in a superuser session keeps the history too
DROP USER issue93, does_not_exist;                    -- error, unknown role
SELECT count(*) FROM pg_password_history WHERE rolename = 'issue93';
-- a successful DROP ROLE removes it
DROP USER issue93;
DROP USER issue93_victim;
SELECT count(*) FROM pg_password_history WHERE rolename LIKE 'issue93%';
SELECT pg_password_history_reset();
