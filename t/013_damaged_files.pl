# The files of the password history and of the lastlog can be damaged: copied
# by a base backup while they are modified, or partially written before a crash
# of the system. The server must start and work with what is readable.

use strict;
use warnings FATAL => 'all';

use PostgreSQL::Test::Cluster;
use PostgreSQL::Test::Utils;
use Test::More;

my $node = PostgreSQL::Test::Cluster->new('damaged');
$node->init;
$node->append_conf(
	'postgresql.conf', q{
shared_preload_libraries = 'credcheck'
credcheck.history_max_size = 100
credcheck.password_reuse_history = 5
credcheck.lastlog = on
credcheck.lastlog_max = 50
});
$node->start;
$node->safe_psql('postgres', 'CREATE EXTENSION credcheck');
$node->safe_psql('postgres', "CREATE USER dmg PASSWORD 'Dam4gedPwd1'");
$node->safe_psql('postgres', "ALTER USER dmg PASSWORD 'Dam4gedPwd$_'")
  foreach (2 .. 4);
my $list = 'SELECT rolename, password_date, password_hash '
  . 'FROM pg_password_history ORDER BY password_date';
my $before = $node->safe_psql('postgres', $list);

# Overwrite bytes of a file of the data directory, the server is stopped.
sub overwrite
{
	my ($file, $offset, $bytes) = @_;
	open(my $fh, '+<', $node->data_dir . "/$file") or die "open: $!";
	binmode $fh;
	seek($fh, $offset, 0) or die "seek: $!";
	print $fh $bytes;
	close($fh) or die "close: $!";
}

# History: header of 6 integers (magic, version, capacity, nbuckets, nused,
# freehead), buckets, then slots. Make all the buckets point to the first slot
# and this slot to itself: a search would never end.
$node->stop;
overwrite('pg_password_history', 16, pack('l l', 77, 0));
overwrite('pg_password_history', 24, pack('l', 0) x 100);
overwrite('pg_password_history', 24 + 400, pack('l', 0));
# Lastlog: head and nused, after magic, version, stride and capacity
overwrite('credcheck.lastlog', 16, pack('L L', 4000000000, 4000000000));
$node->start;

is($node->safe_psql('postgres', $list), $before, 'the history is readable');
my ($rc, $out, $err) = $node->psql('postgres',
	"SET statement_timeout = '20s'; ALTER USER dmg PASSWORD 'Dam4gedPwd3'",
	timeout => 30);
like($err, qr/password reuse policy/, 'the reuse policy applies');
($rc, $out, $err) = $node->psql('postgres',
	"ALTER USER dmg PASSWORD 'Dam4gedPwd5'", timeout => 30);
is($rc, 0, 'a new password can be saved');
is( $node->safe_psql('postgres', 'SELECT count(*) FROM pg_password_history'),
	5, 'and is in the history');
$node->safe_psql('postgres', "CREATE USER dmg_$_ PASSWORD 'Dam4gedPwd'")
  foreach (1 .. 20);
is( $node->safe_psql('postgres', 'SELECT count(*) FROM pg_password_history'),
	25, 'the free slots are available');
is( $node->safe_psql(
		'postgres', "SELECT count(*) > 0 FROM pg_lastlog WHERE type = 'boot'"),
	't', 'the lastlog works');
like(slurp_file($node->logfile),
	qr/password history repaired, 4 entries found instead of 77/,
	'the repair is logged');

$node->stop;
done_testing();
