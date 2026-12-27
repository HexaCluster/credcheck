# Password masking that pg_regress can not check: content of the server log
# with bind parameters, pg_lastlog and pg_stat_statements.

use strict;
use warnings FATAL => 'all';

use PostgreSQL::Test::Cluster;
use PostgreSQL::Test::Utils;
use Test::More;

my $node = PostgreSQL::Test::Cluster->new('masking');
$node->init;
$node->append_conf(
	'postgresql.conf', qq{
shared_preload_libraries = 'credcheck'
log_statement = 'all'
credcheck.lastlog = on
credcheck.lastlog_track_query = on
});
$node->start;
$node->safe_psql('postgres', 'CREATE EXTENSION credcheck');
$node->safe_psql('postgres', 'CREATE USER masked');

# The masked copy of the statement made for the log must not prevent the
# statement from being recorded in pg_lastlog.
$node->safe_psql(
	'postgres',
	"SELECT 'previous query';\nSELECT 'password ''Dat4Pwd''', 'last query';",
	extra_params => [ '--username', 'masked' ]);
$node->poll_query_until('postgres',
	"SELECT count(*) = 1 FROM pg_lastlog WHERE username = 'masked' AND state = 'disconnected'"
) or die 'session not recorded';
my $query = $node->safe_psql('postgres',
	"SELECT query FROM pg_lastlog WHERE username = 'masked'");
like($query, qr/last query/, 'the last query is recorded');
unlike($query, qr/Dat4Pwd/, 'and its password is masked');

# Bind parameters (pgbench is available for all versions).
my $script = $node->basedir . '/check.sql';
append_to_file($script,
	"\\set n random(1, 1)\nSELECT pg_check_password('masked', 'B1ndPwd' || :n), :n;\n"
);
$node->command_ok(
	[
		'pgbench', '-n', '-t', '1', '-M', 'extended', '-f', $script,
		'-h', $node->host, '-p', $node->port, 'postgres'
	],
	'extended protocol');
my $log = slurp_file($node->logfile);
like($log, qr/parameters: \$1 = '\.'/i, 'bind parameters are masked');
unlike($log, qr/B1ndPwd|Dat4Pwd/, 'no password in the server log');

# Statements executed by a function in pg_stat_statements.
SKIP:
{
	my ($rc) = $node->psql('postgres', 'CREATE EXTENSION pg_stat_statements');
	skip 'pg_stat_statements is not installed', 2 if $rc != 0;
	$node->append_conf(
		'postgresql.conf', qq{
shared_preload_libraries = 'pg_stat_statements,credcheck'
pg_stat_statements.track = 'all'
});
	$node->restart;
	$node->safe_psql('postgres',
		q{DO $$ BEGIN EXECUTE 'CREATE USER nested PASSWORD ''N3stedPwd'''; END $$});
	my $stat = $node->safe_psql('postgres',
		"SELECT query FROM pg_stat_statements WHERE query LIKE '%USER nested%'");
	like($stat, qr/^CREATE USER nested PASSWORD '\.+'$/m,
		'the nested statement is recorded');
	unlike($stat, qr/N3stedPwd/, 'and its password is masked');
}

$node->stop;
done_testing();
