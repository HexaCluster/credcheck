LOAD 'credcheck';

-- The superuser running the tests is not necessarily named postgres.
SELECT current_user AS superuser \gset

SET credcheck.password_change_first_login = true;
CREATE USER aaa PASSWORD 'DummY';
-- verify that credcheck_internal.force_change_password is present after user creation
SELECT 1 FROM pg_catalog.pg_db_role_setting WHERE setrole='aaa'::regrole AND 'credcheck_internal.force_change_password=true'=ANY(setconfig);
DROP USER aaa;
-- same thing when the user is created from a DO block or a function
DO $$ BEGIN CREATE USER aaa_do PASSWORD 'DummY'; END $$;
CREATE FUNCTION create_aaa_func() RETURNS void LANGUAGE plpgsql AS
$$ BEGIN CREATE USER aaa_func PASSWORD 'DummY'; END $$;
SELECT create_aaa_func();
SELECT setrole::regrole FROM pg_catalog.pg_db_role_setting WHERE 'credcheck_internal.force_change_password=true'=ANY(setconfig) ORDER BY 1;
DROP FUNCTION create_aaa_func();
DROP USER aaa_do;
DROP USER aaa_func;

-- Enforcement when a forced role actually logs in.
-- Create a forced role and reconnect as it so that
-- credcheck_internal.force_change_password is applied at login, exactly as in
-- production (the flag comes from pg_db_role_setting, not from a manual SET).
SET credcheck.password_change_first_login = true;
CREATE USER forced_login PASSWORD 'DummY1passWORD!';
\c - forced_login

-- Session/transaction-control statements that drivers and connection poolers
-- must be able to issue while establishing a session (pgbouncer varcache_apply,
-- pgbouncer server_reset_query = DISCARD ALL, JDBC/libpq startup SETs). These
-- must be allowed even though the role has not changed its password yet.
SET client_encoding = 'UTF8';
SET application_name = 'x';
BEGIN;
COMMIT;
DISCARD ALL;

-- The flag stays armed after DISCARD ALL, so real data access is still blocked -- and, unlike the swallowed
-- pooler-setup error, this one reaches the client.
SELECT 1;

-- DDL and other utility statements remain blocked too.
CREATE TABLE t_force (i int);

-- A forced session must not be able to clear the flag itself.
SET credcheck_internal.force_change_password = false;

-- Setting the same password again is not a password change.
ALTER USER forced_login PASSWORD 'DummY1passWORD!';
SELECT 1;
-- Nor is setting it back before the end of the transaction.
BEGIN;
ALTER USER forced_login PASSWORD 'Tempor4rypassWORD!';
ALTER USER forced_login PASSWORD 'DummY1passWORD!';
COMMIT;
SELECT 1;

-- The password change itself is allowed and clears the forced state.
ALTER USER forced_login PASSWORD 'BrandNew3passWORD!';
SELECT 1 AS after_password_change;
-- DISCARD ALL (pgbouncer server_reset_query) does not force it again.
DISCARD ALL;
SELECT 1 AS after_discard_all;

-- Reconnect as the superuser to clean up.
\c - :superuser
DROP USER forced_login;
