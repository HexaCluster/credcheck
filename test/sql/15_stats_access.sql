--
-- The members of pg_read_all_stats can use the views, without the hashes of
-- the passwords. The other roles can not. See t/002_lastlog.pl for pg_lastlog.
--
LOAD 'credcheck';
SET credcheck.password_reuse_history = 2;
SET credcheck.max_auth_failure = 3;
CREATE ROLE stats_target PASSWORD 'St4tsTarget';
SELECT credcheck_record_auth_failure('stats_target');
CREATE ROLE stats_reader;
CREATE ROLE stats_none;
GRANT pg_read_all_stats TO stats_reader;

-- superuser: everything
SELECT rolename, password_date IS NOT NULL AS has_date, password_hash IS NOT NULL AS has_hash
  FROM pg_password_history WHERE rolename = 'stats_target';

-- member of pg_read_all_stats: no hash
SET ROLE stats_reader;
SELECT rolename, password_date IS NOT NULL AS has_date, password_hash IS NOT NULL AS has_hash
  FROM pg_password_history WHERE rolename = 'stats_target';
SELECT password_hash IS NOT NULL AS has_hash
  FROM pg_password_history() WHERE rolename = 'stats_target';
SELECT roleid, failure_count FROM pg_banned_role WHERE roleid = 'stats_target'::regrole;
-- but nothing can be changed
SELECT pg_password_history_reset();
SELECT pg_banned_role_reset();
RESET ROLE;

-- no privilege
SET ROLE stats_none;
SELECT count(*) FROM pg_password_history;
SELECT count(*) FROM pg_password_history();
SELECT count(*) FROM pg_banned_role;
SELECT count(*) FROM pg_banned_role();
SELECT count(*) FROM credcheck_lastlog();
RESET ROLE;

SELECT pg_banned_role_reset('stats_target');
DROP ROLE stats_target;
DROP ROLE stats_reader;
DROP ROLE stats_none;
