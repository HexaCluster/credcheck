# The files of the password history and of the lastlog must be mapped once in
# the postmaster, also after a crash of a backend (issue #114).

use strict;
use warnings FATAL => 'all';

use PostgreSQL::Test::Cluster;
use PostgreSQL::Test::Utils;
use Test::More;

plan skip_all => 'requires /proc' unless -r "/proc/$$/maps";

my $node = PostgreSQL::Test::Cluster->new('crash_restart');
$node->init;
$node->append_conf(
	'postgresql.conf', q{
shared_preload_libraries = 'credcheck'
restart_after_crash = on
credcheck.lastlog = on
});
$node->start;
$node->safe_psql('postgres', 'CREATE EXTENSION credcheck');

sub mappings
{
	my ($file) = @_;
	my ($pid) = split(/\n/, slurp_file($node->data_dir . '/postmaster.pid'));
	return scalar(grep { /\/\Q$file\E$/ } split(/\n/, slurp_file("/proc/$pid/maps")));
}

is(mappings('pg_password_history'), 1, 'history mapped once at start');
is(mappings('credcheck.lastlog'), 1, 'lastlog mapped once at start');

foreach (1 .. 2)
{
	my $pid = $node->safe_psql('postgres',
		"SELECT pid FROM pg_stat_activity WHERE backend_type = 'checkpointer'");
	kill 'KILL', $pid;
	$node->poll_query_until('postgres',
		"SELECT count(*) = 1 FROM pg_stat_activity WHERE backend_type = 'checkpointer' AND pid <> $pid"
	) or die 'the server has not restarted';
}

is(mappings('pg_password_history'), 1, 'history mapped once after two crashes');
is(mappings('credcheck.lastlog'), 1, 'lastlog mapped once after two crashes');
is($node->safe_psql('postgres', "SELECT count(*) > 0 FROM pg_lastlog"),
	't', 'lastlog still works');

$node->stop;
done_testing();
