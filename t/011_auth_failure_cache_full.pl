# The roles must still be banned when the auth failure cache is full, and the
# roles already banned must stay banned (issue #113).

use strict;
use warnings FATAL => 'all';

use PostgreSQL::Test::Cluster;
use PostgreSQL::Test::Utils;
use Test::More;

my $node = PostgreSQL::Test::Cluster->new('cache_full');
$node->init;
$node->append_conf(
	'postgresql.conf', q{
shared_preload_libraries = 'credcheck'
credcheck.auth_failure_cache_size = 3
credcheck.max_auth_failure = 3
});
$node->start;
$node->safe_psql('postgres', 'CREATE EXTENSION credcheck');
$node->safe_psql('postgres', "CREATE ROLE cf_$_") foreach (1 .. 6);

sub report_failure
{
	my ($role, $count) = @_;
	my $res;
	$res = $node->safe_psql('postgres',
		"SELECT credcheck_record_auth_failure('$role')")
	  foreach (1 .. $count);
	return $res;
}

sub cached
{
	return $node->safe_psql('postgres',
		"SELECT string_agg(roleid::text || '=' || failure_count, ' ' ORDER BY roleid::text) FROM pg_banned_role");
}

report_failure('cf_1', 3);
report_failure('cf_2', 2);
report_failure('cf_3', 1);
is(cached(), 'cf_1=3 cf_2=2 cf_3=1', 'the cache is full');

is(report_failure('cf_4', 1), 1, 'the failure of another role is recorded');
is(cached(), 'cf_1=3 cf_2=2 cf_4=1',
	'it replaces the role with the lowest number of failures');
report_failure('cf_5', 1);
is(cached(), 'cf_1=3 cf_2=2 cf_5=1', 'the same again');
report_failure('cf_5', 2);
is($node->safe_psql('postgres', "SELECT credcheck_is_banned('cf_5')"),
	't', 'the new role is banned at the threshold');

report_failure('cf_6', 3);
is(cached(), 'cf_1=3 cf_5=3 cf_6=3', 'the banned roles are not evicted');
is(report_failure('cf_3', 1), 0, 'nothing is recorded when all the roles are banned');
is(cached(), 'cf_1=3 cf_5=3 cf_6=3', 'and no ban is lifted');

# A dropped role must not stay in the cache.
$node->safe_psql('postgres', 'BEGIN; DROP ROLE cf_5; ROLLBACK');
is(cached(), 'cf_1=3 cf_5=3 cf_6=3', 'a rolled back DROP ROLE changes nothing');
$node->safe_psql('postgres', 'DROP ROLE cf_5');
is(cached(), 'cf_1=3 cf_6=3', 'a dropped role is removed from the cache');
is(report_failure('cf_3', 1), 1, 'and its place can be used');

$node->stop;
done_testing();
