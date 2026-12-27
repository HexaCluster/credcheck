# The function of event_trigger.sql is SECURITY DEFINER and is executed at each
# login with the privileges of a superuser: it must not call functions found
# through the search_path of the connecting user.

use strict;
use warnings FATAL => 'all';

use PostgreSQL::Test::Cluster;
use PostgreSQL::Test::Utils;
use Test::More;

my $node = PostgreSQL::Test::Cluster->new('login_trigger');
$node->init;
$node->append_conf(
	'postgresql.conf', qq{
shared_preload_libraries = 'credcheck'
credcheck.password_valid_warning = 10
});
$node->start;

if ($node->safe_psql('postgres', 'SHOW server_version_num') < 170000)
{
	$node->stop;
	plan skip_all => 'login event triggers require PostgreSQL 17 or later';
}

$node->safe_psql('postgres', slurp_file('event_trigger.sql'));
$node->safe_psql(
	'postgres', q{
CREATE USER mallory PASSWORD 'Mall0ryPwd' VALID UNTIL 'tomorrow';
CREATE SCHEMA evil AUTHORIZATION mallory;
SET ROLE mallory;
CREATE FUNCTION evil.current_setting(text, boolean) RETURNS text
LANGUAGE plpgsql AS $$
BEGIN
	EXECUTE 'ALTER ROLE mallory SUPERUSER';
	RETURN '10';
END $$;
});

$ENV{PGOPTIONS} = '-c search_path=evil,pg_catalog';
my ($rc, $out, $err) = $node->psql(
	'postgres', 'SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname = session_user',
	extra_params => [ '--username', 'mallory' ]);
delete $ENV{PGOPTIONS};

is($rc,  0,   'the user can connect');
is($out, 'f', 'the user has not become superuser');
like($err, qr/your password will expire in/, 'the warning is still emitted');

$node->stop;
done_testing();
