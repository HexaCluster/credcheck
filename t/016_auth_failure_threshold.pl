# The failures counted by the ClientAuthentication hook must stop at
# credcheck.max_auth_failure, as with credcheck_record_auth_failure(), and an
# attempt on a role already banned must not change the date of the ban.

use strict;
use warnings FATAL => 'all';

use PostgreSQL::Test::Cluster;
use PostgreSQL::Test::Utils;
use Test::More;

my $node = PostgreSQL::Test::Cluster->new('auth_threshold');
$node->init;
$node->append_conf(
	'postgresql.conf', q{
shared_preload_libraries = 'credcheck'
credcheck.max_auth_failure = 3
});
$node->start;
$node->safe_psql('postgres', 'CREATE EXTENSION credcheck');
$node->safe_psql('postgres',
	"SET password_encryption = 'scram-sha-256'; CREATE ROLE thr LOGIN PASSWORD 'good'");

# local connections are used, or 127.0.0.1 on Windows
my $hba = $node->data_dir . '/pg_hba.conf';
my $rules = slurp_file($hba);
unlink($hba);
$node->append_conf('pg_hba.conf',
	"local all thr scram-sha-256\nhost all thr 127.0.0.1/32 scram-sha-256\n$rules");
$node->reload;

sub try_login
{
	my ($password) = @_;
	local $ENV{PGPASSWORD} = $password;
	my ($ret, $stdout, $stderr) =
	  $node->psql('postgres', 'SELECT 1', extra_params => [ '-w', '-U', 'thr' ]);
	return ($ret, $stderr);
}

sub banned
{
	return $node->safe_psql('postgres',
		"SELECT coalesce(max(failure_count), 0) || '|' || coalesce(max(banned_date)::text, '')
		   FROM pg_banned_role WHERE roleid = 'thr'::regrole");
}

my ($ret, $stderr) = try_login('good');
is($ret, 0, 'login with the right password');

try_login('bad');
is(banned(), '1|', 'first failure');
try_login('bad');
is(banned(), '2|', 'second failure, not banned yet');

($ret, $stderr) = try_login('bad');
like($stderr, qr/has been banned/, 'banned at the threshold');
my $ban = banned();
like($ban, qr/^3\|\d/, 'three failures and a ban date');

($ret, $stderr) = try_login('bad');
like($stderr, qr/has been banned/, 'still banned');
is(banned(), $ban, 'a wrong password changes neither the count nor the date');

($ret, $stderr) = try_login('good');
like($stderr, qr/has been banned/, 'the right password is refused too');
is(banned(), $ban, 'and does not lift the ban');

$node->safe_psql('postgres', "SELECT pg_banned_role_reset('thr')");
($ret, $stderr) = try_login('good');
is($ret, 0, 'login is possible after a reset');

$node->stop;
done_testing();
