-- credcheck extension for PostgreSQL
-- Copyright (c) 2021-2023 MigOps Inc
-- Copyright (c) 2023 Gilles Darold
-- Copyright (c) 2024-2026 HexaCluster Corp

-- complain if script is sourced in psql, rather than via CREATE EXTENSION
\echo Use "CREATE EXTENSION credcheck" to load this file. \quit

----
-- Remove all entries from password history.
-- Returns the number of entries removed.
----
CREATE FUNCTION pg_password_history_reset( )
RETURNS integer
AS 'MODULE_PATHNAME'
LANGUAGE C VOLATILE;

----
-- Remove entries of the specified user from password history.
-- Returns the number of entries removed.
----
CREATE FUNCTION pg_password_history_reset( IN username name )
RETURNS integer
AS 'MODULE_PATHNAME'
LANGUAGE C STRICT VOLATILE;

----
-- Look at password history entries
----
CREATE FUNCTION pg_password_history (
	OUT rolename name,
	OUT password_date timestamp with time zone,
	OUT password_hash text
)
RETURNS SETOF record
AS 'MODULE_PATHNAME'
LANGUAGE C STRICT VOLATILE;

-- Register a view on the function for ease of use.
CREATE VIEW pg_password_history AS
  SELECT * FROM pg_password_history();
REVOKE ALL ON FUNCTION pg_password_history() FROM PUBLIC;
REVOKE ALL ON pg_password_history FROM PUBLIC;
-- The privileges on the function of a view are those of the user of the view.
-- The column password_hash is NULL when the user is not a superuser.
GRANT EXECUTE ON FUNCTION pg_password_history() TO pg_read_all_stats;
GRANT SELECT ON pg_password_history TO pg_read_all_stats;

----
-- Change password creation timestamp for all entries of the specified
-- user in the password history. Proposed for testing purpose only.
-- Returns the number of entries changed.
----
CREATE FUNCTION pg_password_history_timestamp( IN username name, IN new_timestamp timestamp with time zone)
RETURNS integer
AS 'MODULE_PATHNAME'
LANGUAGE C STRICT VOLATILE;

-- Don't want this to be available to non-superusers.
REVOKE ALL ON FUNCTION pg_password_history_reset() FROM PUBLIC;
REVOKE ALL ON FUNCTION pg_password_history_reset(name) FROM PUBLIC;
REVOKE ALL ON FUNCTION pg_password_history_timestamp(name, timestamp with time zone) FROM PUBLIC;

----
-- Remove all entries from authent failure cache.
-- Returns the number of entries removed.
----
CREATE FUNCTION pg_banned_role_reset( )
RETURNS integer
AS 'MODULE_PATHNAME'
LANGUAGE C VOLATILE;

----
-- Remove entries of the specified user from authent failure cache.
-- Returns the number of entries removed.
----
CREATE FUNCTION pg_banned_role_reset( IN username name )
RETURNS integer
AS 'MODULE_PATHNAME'
LANGUAGE C STRICT VOLATILE;

----
-- Look at authent failure cache entries
----
CREATE FUNCTION pg_banned_role (
	OUT roleid Oid,
	OUT failure_count integer,
	OUT banned_date timestamp with time zone
)
RETURNS SETOF record
AS 'MODULE_PATHNAME'
LANGUAGE C STRICT VOLATILE;

-- Register a view on the function for ease of use.
CREATE VIEW pg_banned_role AS
  SELECT roleid::regrole, failure_count, banned_date FROM pg_banned_role();

-- Don't want this to be available to non-superusers.
REVOKE ALL ON FUNCTION pg_banned_role_reset() FROM PUBLIC;
REVOKE ALL ON FUNCTION pg_banned_role_reset(name) FROM PUBLIC;

REVOKE ALL ON FUNCTION pg_banned_role() FROM PUBLIC;
REVOKE ALL ON pg_banned_role FROM PUBLIC;
GRANT EXECUTE ON FUNCTION pg_banned_role() TO pg_read_all_stats;
GRANT SELECT ON pg_banned_role TO pg_read_all_stats;
----
-- Record an authentication failure reported from outside PostgreSQL, for
-- environments where a connection pooler (e.g. PgBouncer with auth_query)
-- verifies the password itself so the failure never reaches the backend's
-- ClientAuthentication hook. credcheck applies the same credcheck.max_auth_failure
-- threshold and shared ban state as for direct connections. Returns the new
-- failure count for the role.
----
CREATE FUNCTION credcheck_record_auth_failure( IN username name )
RETURNS integer
AS 'MODULE_PATHNAME'
LANGUAGE C STRICT VOLATILE;

----
-- Return true when a role is currently banned. Intended to be called from the
-- pooler's auth_query function so a banned role can be refused at the edge.
----
CREATE FUNCTION credcheck_is_banned( IN username name )
RETURNS boolean
AS 'MODULE_PATHNAME'
LANGUAGE C STRICT STABLE;

-- record_auth_failure can ban any role, so keep it off PUBLIC: the operator
-- GRANTs EXECUTE to the trusted reporting role only (e.g. the fail2ban DB user).
REVOKE ALL ON FUNCTION credcheck_record_auth_failure(name) FROM PUBLIC;
-- is_banned only reads state; the operator GRANTs it to the pooler auth_query role.
REVOKE ALL ON FUNCTION credcheck_is_banned(name) FROM PUBLIC;



----
-- Check a candidate password (and the associated username) against the
-- configured credcheck username/password policy without creating or
-- altering a role. Raises the same error as CREATE/ALTER ROLE would when
-- the policy is violated, and returns true when the password is accepted.
-- Note: the password reuse policy is not evaluated here
----
CREATE FUNCTION pg_check_password( IN username name, IN password text )
RETURNS boolean
AS 'MODULE_PATHNAME'
LANGUAGE C STRICT VOLATILE;

----
-- lastlog: utmp/wtmp-like login history (see credcheck.lastlog GUC).
----
CREATE FUNCTION credcheck_lastlog (
	OUT type        text,
	OUT username    text,
	OUT pid         integer,
	OUT client_addr text,
	OUT client_port integer,
	OUT login_time  timestamp with time zone,
	OUT logout_time timestamp with time zone,
	OUT duration    interval,
	OUT state       text,
	OUT query       text
)
RETURNS SETOF record
AS 'MODULE_PATHNAME', 'credcheck_lastlog'
LANGUAGE C VOLATILE;

CREATE VIEW pg_lastlog AS
  SELECT * FROM credcheck_lastlog();

REVOKE ALL ON FUNCTION credcheck_lastlog() FROM PUBLIC;
REVOKE ALL ON pg_lastlog FROM PUBLIC;
GRANT EXECUTE ON FUNCTION credcheck_lastlog() TO pg_read_all_stats;
GRANT SELECT ON pg_lastlog TO pg_read_all_stats;
