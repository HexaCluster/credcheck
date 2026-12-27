# pg_lastlog: queries of databases with another encoding, change of
# the size of the history.

use strict;
use warnings FATAL => 'all';

use PostgreSQL::Test::Cluster;
use PostgreSQL::Test::Utils;
use Test::More;

my $node = PostgreSQL::Test::Cluster->new('lastlog_robustness');
$node->init(extra => [ '--encoding', 'UTF8', '--locale', 'C' ]);
$node->append_conf(
	'postgresql.conf', q{
shared_preload_libraries = 'credcheck'
credcheck.lastlog = on
credcheck.lastlog_track_query = on
});
$node->start;
$node->safe_psql('postgres', 'CREATE EXTENSION credcheck');

# ---------------------------------------------------------------------------
# Encoding
# ---------------------------------------------------------------------------
$node->safe_psql('postgres',
	"CREATE DATABASE lat ENCODING 'LATIN1' LC_COLLATE 'C' LC_CTYPE 'C' TEMPLATE template0");
$node->safe_psql('postgres', 'CREATE USER lluser');
{
	local $ENV{PGCLIENTENCODING} = 'LATIN1';
	$node->safe_psql('lat', "SELECT '\xe9t\xe9'",
		extra_params => [ '--username', 'lluser' ]);
}
$node->poll_query_until('postgres',
	"SELECT count(*) = 1 FROM pg_lastlog WHERE username = 'lluser' AND state = 'disconnected'"
) or die 'session not recorded';
is( $node->safe_psql(
		'postgres', "SELECT query FROM pg_lastlog WHERE username = 'lluser'"),
	"SELECT '?t?'",
	'the characters not valid in the current database are replaced');

# ---------------------------------------------------------------------------
# Size of the history
# ---------------------------------------------------------------------------
my $users = "SELECT login_time, logout_time, pid, query FROM pg_lastlog "
  . "WHERE username = 'lluser' AND state = 'disconnected' ORDER BY login_time";
$node->safe_psql('postgres', "SELECT 'session $_'",
	extra_params => [ '--username', 'lluser' ])
  foreach (1 .. 5);
$node->poll_query_until('postgres',
	"SELECT count(*) = 6 FROM pg_lastlog WHERE username = 'lluser' AND state = 'disconnected'"
) or die 'sessions not recorded';
my $before = $node->safe_psql('postgres', $users);

$node->append_conf('postgresql.conf', 'credcheck.lastlog_max = 3000');
$node->restart;
is($node->safe_psql('postgres', $users),
	$before, 'the history is kept when lastlog_max is increased');
is( $node->safe_psql(
		'postgres', "SELECT count(*) FROM pg_lastlog WHERE type = 'crash'"),
	0, 'no crash is recorded');

$node->append_conf('postgresql.conf', 'credcheck.lastlog_query_size = 15');
$node->restart;
is( $node->safe_psql('postgres',
		"SELECT DISTINCT query FROM pg_lastlog WHERE username = 'lluser' AND query LIKE '%ses%'"),
	"SELECT 'sessio", 'the queries are cut when lastlog_query_size is decreased');

$node->append_conf('postgresql.conf', 'credcheck.lastlog_max = 16');
$node->restart;
is( $node->safe_psql('postgres', 'SELECT count(*) <= 17 FROM pg_lastlog'),
	't', 'the oldest records are removed when lastlog_max is decreased');
is( $node->safe_psql('postgres',
		"SELECT login_time, logout_time, pid FROM pg_lastlog WHERE type = 'shutdown' ORDER BY login_time DESC LIMIT 1"
	) ne '',
	1, 'and the most recent ones are kept');

$node->stop;
done_testing();
