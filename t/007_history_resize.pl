# A change of credcheck.history_max_size must not erase the password history.

use strict;
use warnings FATAL => 'all';

use PostgreSQL::Test::Cluster;
use PostgreSQL::Test::Utils;
use Test::More;

my $node = PostgreSQL::Test::Cluster->new('history_resize');
$node->init;
$node->append_conf(
	'postgresql.conf', qq{
shared_preload_libraries = 'credcheck'
credcheck.history_max_size = 100
credcheck.password_reuse_history = 10
});
$node->start;
$node->safe_psql('postgres', 'CREATE EXTENSION credcheck');
$node->safe_psql('postgres', "CREATE USER histo PASSWORD 'Hist0Pwd1'");
$node->safe_psql('postgres', "ALTER USER histo PASSWORD 'Hist0Pwd$_'")
  foreach (2 .. 5);

my $list = 'SELECT rolename, password_date, password_hash '
  . 'FROM pg_password_history ORDER BY password_date';
my $before = $node->safe_psql('postgres', $list);
is(scalar(split(/\n/, $before)), 5, 'five passwords in the history');

sub resize
{
	my ($size) = @_;
	$node->safe_psql('postgres',
		"ALTER SYSTEM SET credcheck.history_max_size = $size");
	$node->restart;
}

resize(5000);
is($node->safe_psql('postgres', $list),
	$before, 'the history is kept when the size is increased');
my ($rc, $out, $err) =
  $node->psql('postgres', "ALTER USER histo PASSWORD 'Hist0Pwd2'");
like($err, qr/password reuse policy/, 'the reuse policy still applies');

$node->restart;
is($node->safe_psql('postgres', $list),
	$before, 'the history is kept by a restart after the resize');

resize(50);
is($node->safe_psql('postgres', $list),
	$before, 'the history is kept when the size is decreased');

resize(3);
my @last = (split(/\n/, $before))[ 2 .. 4 ];
is($node->safe_psql('postgres', $list),
	join("\n", @last), 'the most recent passwords are kept when it is too small');
($rc, $out, $err) =
  $node->psql('postgres', "ALTER USER histo PASSWORD 'Hist0Pwd5'");
like($err, qr/password reuse policy/, 'the reuse policy applies to them');

$node->stop;
done_testing();
