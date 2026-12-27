--
-- A user that is not allowed to change the password of a role must not be able
-- to know if a password is in its history: the error is always the same.
--
LOAD 'credcheck';
SET credcheck.password_reuse_history = 5;
CREATE ROLE reuse_victim PASSWORD 'V1ctimPwd';
CREATE ROLE reuse_attacker;
SET ROLE reuse_attacker;
-- The wording of the error depends on the PostgreSQL version, compare them.
DO $$
DECLARE
	stmt text;
	pwd text;
	msg text[] := '{}';
BEGIN
	FOREACH stmt IN ARRAY ARRAY['ALTER', 'CREATE'] LOOP
		msg := '{}';
		FOREACH pwd IN ARRAY ARRAY['Wr0ngPwd1', 'V1ctimPwd'] LOOP
			BEGIN
				EXECUTE format('%s ROLE reuse_victim PASSWORD %L', stmt, pwd);
				RAISE NOTICE 'statement accepted';
			EXCEPTION WHEN OTHERS THEN
				msg := msg || (SQLSTATE || SQLERRM);
			END;
		END LOOP;
		RAISE NOTICE '% ROLE: same error %, permission denied %', stmt,
			msg[1] = msg[2], msg[2] LIKE '42501%';
	END LOOP;
END $$;
RESET ROLE;
-- the policy still applies to those who have the privilege
ALTER ROLE reuse_victim PASSWORD 'V1ctimPwd';          -- error, reuse
ALTER ROLE reuse_victim PASSWORD 'V1ctimPwd2';
ALTER ROLE reuse_victim PASSWORD 'V1ctimPwd';          -- error, reuse
SELECT count(*) FROM pg_password_history WHERE rolename = 'reuse_victim';
DROP ROLE reuse_victim;
DROP ROLE reuse_attacker;
