LOAD 'credcheck';

SET log_statement = 'all';
SET lc_messages = 'C';
SET credcheck.password_min_length = 8;
SET credcheck.password_min_special = 0;
SET credcheck.password_min_digit = 0;
SET credcheck.password_min_upper = 0;
SET credcheck.password_min_lower = 0;
SET credcheck.password_contain_username = false;

-- Enabled by default
SHOW credcheck.no_password_logging;
SET client_min_messages TO LOG;

CREATE ROLE alice LOGIN PASSWORD 'Sup3rStr0ng!';
ALTER ROLE alice ENCRYPTED PASSWORD 'An0therGoodOne#';

-- Normal string literal with a doubled (embedded) quote.
CREATE ROLE bob LOGIN PASSWORD 'pa''ss W0rdX1';
-- Escape-string constant with a backslash escape.
CREATE ROLE dave LOGIN PASSWORD E'pa\ss W0rdX2';
-- Rejected password (too short) -> ERROR + "STATEMENT:" line.
ALTER ROLE alice PASSWORD 'Zq3xK';
-- Ordinary data mentioning "password", and a comment containing the word
SELECT 'my password is hunter2' AS note;
/* set the password here */ CREATE ROLE carol LOGIN PASSWORD 'Comm3ntPwd!';
-- A comment between the PASSWORD keyword and its value.
ALTER ROLE carol PASSWORD /* new one */ 'Bl0ckC0mmentPwd!';
-- psql removes line comments before version 15, keep them in a DO block.
DO $$ BEGIN
  ALTER ROLE carol PASSWORD -- new one
    'L1neC0mment' -- first part
    'Pwd!';
END $$;
-- String constant with Unicode escapes.
ALTER ROLE carol PASSWORD U&'Un1c\0064dePwd!';
-- String constant continued on the following lines.
ALTER ROLE carol PASSWORD 'C0ntinued'
  'Pwd!';
ALTER ROLE carol PASSWORD E'C0nt\\x69nued'
  'EscPwd!' VALID UNTIL 'infinity';
-- Rejected password (too short) written the same ways.
ALTER ROLE carol PASSWORD /* new one */ U&'Zq\0033'
  'xK';

-- Issue #88: dollar-quoted password value.
CREATE ROLE erin LOGIN PASSWORD $mask_me$D0llarPwd!x$mask_me$;
-- Issue #88: password inside a DO block, dollar-quoted or single-quoted.
DO $$ BEGIN CREATE ROLE frank LOGIN PASSWORD 'D0blockPwd!'; END $$;
DO 'BEGIN CREATE ROLE gina LOGIN PASSWORD ''D0quotedPwd!''; END';
-- Issue #88: arguments of pg_check_password(), positional and named.
SELECT pg_check_password('erin', 'Ch3ckedPwd!');
SELECT pg_check_password(username => 'erin', password => 'Ch3ckedPwd!');
-- Equal sign after the keyword: syntax error, but the statement is logged.
ALTER ROLE erin PASSWORD = 'Equ4lPwd!';
-- Escape string constant that contains the statement.
DO $$ BEGIN EXECUTE E'ALTER ROLE erin PASSWORD \'EstrPwd!\''; END $$;
DO E'BEGIN ALTER ROLE erin PASSWORD \x27Estr2Pwd!\x27; END';
-- Quoted option name.
CREATE FOREIGN DATA WRAPPER mask_fdw;
CREATE SERVER mask_srv FOREIGN DATA WRAPPER mask_fdw;
CREATE USER MAPPING FOR erin SERVER mask_srv OPTIONS ("password" 'Qu0tedPwd!');
ALTER USER MAPPING FOR erin SERVER mask_srv OPTIONS (ADD sslpassword 'SslPwd!');
DROP FOREIGN DATA WRAPPER mask_fdw CASCADE;
-- An escape string mentioning "password" is left alone.
SELECT E'the password is\tnot here' AS note;
-- Data mentioning "password" in a dollar-quoted string is left alone.
SELECT $$the password is not here$$ AS note;
-- A positional parameter is not a dollar quote.
PREPARE p(text) AS SELECT $1 AS v, $$password '$$ AS w;
EXECUTE p('keep me');
DEALLOCATE p;

-- Masking must not change the statement that is executed. At this log level
-- a message is logged before the statement is parsed.
SET password_encryption = 'md5';
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_settings WHERE name = 'md5_password_warnings') THEN
    PERFORM set_config('md5_password_warnings', 'off', false);
  END IF;
END $$;
SET log_min_messages = debug5;
ALTER ROLE alice PASSWORD 'N0tMaskedPwd!';
RESET log_min_messages;
SELECT rolpassword = 'md5' || md5(repeat('.', 13) || rolname) AS stored_as_dots,
       rolpassword = 'md5' || md5('N0tMasked' || 'Pwd!' || rolname) AS stored_as_given
  FROM pg_authid WHERE rolname = 'alice';
RESET password_encryption;

-- Normal behavior when no_password_logging is disabled
SET credcheck.no_password_logging = off;
ALTER ROLE alice PASSWORD 'Zq3xK';

DROP ROLE alice;
DROP ROLE bob;
DROP ROLE dave;
DROP ROLE carol;
DROP ROLE erin;
DROP ROLE frank;
DROP ROLE gina;

