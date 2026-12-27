# Issue #116: a transaction can still fail at commit, here on a serialization
# failure. Its password change must not be found in the history.

setup
{
	CREATE TABLE ser_t (k int);
	CREATE ROLE iso_ser;
	SET credcheck.password_reuse_history = 5;
	ALTER ROLE iso_ser PASSWORD 'Ser_Pass_0001';
}

teardown
{
	DROP TABLE ser_t;
	DROP ROLE iso_ser;
}

session s1
setup		{ SET credcheck.password_reuse_history = 5; }
step s1begin	{ BEGIN ISOLATION LEVEL SERIALIZABLE; }
step s1read	{ SELECT count(*) FROM ser_t; }
step s1write	{ INSERT INTO ser_t VALUES (10); }
step s1pwd	{ ALTER ROLE iso_ser PASSWORD 'Ser_Pass_0002'; }
step s1commit	{ COMMIT; }
step s1hist	{ SELECT count(*) FROM pg_password_history WHERE rolename = 'iso_ser'; }

session s2
setup		{ BEGIN ISOLATION LEVEL SERIALIZABLE; }
step s2read	{ SELECT count(*) FROM ser_t; }
step s2write	{ INSERT INTO ser_t VALUES (20); }
step s2commit	{ COMMIT; }

# The commit of s1 fails: the password can still be used after.
permutation s1begin s1read s1write s1pwd s2read s2write s2commit s1commit s1hist s1pwd s1hist
