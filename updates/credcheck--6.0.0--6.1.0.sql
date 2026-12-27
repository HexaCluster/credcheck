-- credcheck extension for PostgreSQL
-- Copyright (c) 2024-2026 HexaCluster Corp - All rights reserved.

-- complain if script is sourced in psql, rather than via ALTER EXTENSION
\echo Use "ALTER EXTENSION credcheck UPDATE TO '6.1.0'" to load this file. \quit

----
-- The date of the ban is a timestamp with time zone (issue #111).
----
DROP VIEW pg_banned_role;
DROP FUNCTION pg_banned_role();

CREATE FUNCTION pg_banned_role (
	OUT roleid Oid,
	OUT failure_count integer,
	OUT banned_date timestamp with time zone
)
RETURNS SETOF record
AS 'MODULE_PATHNAME'
LANGUAGE C STRICT VOLATILE;

CREATE VIEW pg_banned_role AS
  SELECT roleid::regrole, failure_count, banned_date FROM pg_banned_role();

REVOKE ALL ON FUNCTION pg_banned_role() FROM PUBLIC;
REVOKE ALL ON pg_banned_role FROM PUBLIC;
GRANT SELECT ON pg_banned_role TO pg_read_all_stats;

----
-- The databases where the extension was created in version 0.2.0 or older have
-- the password history functions declared with a timestamp without time zone
-- (issue #102). Nothing is done for the others, to keep the privileges and
-- the objects that depend on them.
----
DO $upd$
BEGIN
	IF to_regprocedure('pg_password_history_timestamp(name, timestamp without time zone)') IS NULL THEN
		RETURN;
	END IF;

	DROP VIEW pg_password_history;
	DROP FUNCTION pg_password_history();
	DROP FUNCTION pg_password_history_timestamp(name, timestamp without time zone);

	CREATE FUNCTION pg_password_history (
		OUT rolename name,
		OUT password_date timestamp with time zone,
		OUT password_hash text
	)
	RETURNS SETOF record
	AS 'MODULE_PATHNAME'
	LANGUAGE C STRICT VOLATILE;

	CREATE VIEW pg_password_history AS
	  SELECT * FROM pg_password_history();
	REVOKE ALL ON FUNCTION pg_password_history() FROM PUBLIC;
	REVOKE ALL ON pg_password_history FROM PUBLIC;
	GRANT SELECT ON pg_password_history TO pg_read_all_stats;

	CREATE FUNCTION pg_password_history_timestamp( IN username name, IN new_timestamp timestamp with time zone)
	RETURNS integer
	AS 'MODULE_PATHNAME'
	LANGUAGE C STRICT VOLATILE;
	REVOKE ALL ON FUNCTION pg_password_history_timestamp(name, timestamp with time zone) FROM PUBLIC;
END
$upd$;

----
-- The members of pg_read_all_stats could not use the views: the privileges on
-- the function of a view are those of the user of the view. The column
-- password_hash of pg_password_history is NULL when the user is not a superuser.
----
GRANT EXECUTE ON FUNCTION pg_password_history() TO pg_read_all_stats;
GRANT EXECUTE ON FUNCTION pg_banned_role() TO pg_read_all_stats;
GRANT EXECUTE ON FUNCTION credcheck_lastlog() TO pg_read_all_stats;
