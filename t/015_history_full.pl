# When the password history is full a role must not prevent the passwords of
# the other roles from being saved.

use strict;
use warnings FATAL => 'all';

use PostgreSQL::Test::Cluster;
use PostgreSQL::Test::Utils;
use Test::More;

my $node = PostgreSQL::Test::Cluster->new('history_full');
$node->init;
$node->append_conf(
	'postgresql.conf', q{
shared_preload_libraries = 'credcheck'
credcheck.history_max_size = 6
credcheck.password_reuse_history = 2
credcheck.password_reuse_interval = 30
});
$node->start;
$node->safe_psql('postgres', 'CREATE EXTENSION credcheck');

sub history
{
	return $node->safe_psql('postgres',
		"SELECT string_agg(rolename || '=' || n, ' ' ORDER BY rolename) FROM "
		  . '(SELECT rolename, count(*) AS n FROM pg_password_history GROUP BY 1) s');
}

$node->safe_psql('postgres', "CREATE USER hf_old PASSWORD 'HfOldPwd1'");
$node->safe_psql('postgres', "CREATE USER hf_many PASSWORD 'HfManyPwd1'");
$node->safe_psql('postgres', "ALTER USER hf_many PASSWORD 'HfManyPwd$_'")
  foreach (2 .. 8);
is(history(), 'hf_many=5 hf_old=1',
	'only the passwords of the role that fills the history are removed');

$node->safe_psql('postgres', "CREATE USER hf_new PASSWORD 'HfNewPwd1'");
$node->safe_psql('postgres', "ALTER USER hf_new PASSWORD 'HfNewPwd2'");
is(history(), 'hf_many=3 hf_new=2 hf_old=1', 'a new role has its history');

foreach my $pwd ('hf_new|HfNewPwd1', 'hf_old|HfOldPwd1', 'hf_many|HfManyPwd8')
{
	my ($role, $password) = split(/\|/, $pwd);
	my ($rc, $out, $err) =
	  $node->psql('postgres', "ALTER USER $role PASSWORD '$password'");
	like($err, qr/password reuse policy/, "the reuse policy applies to $role");
}

$node->stop;
done_testing();
