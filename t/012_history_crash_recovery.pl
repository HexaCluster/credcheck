# The replay of the WAL after a crash must not change the password history: the
# file already contains all the changes made since the checkpoint (issue #115).

use strict;
use warnings FATAL => 'all';

use PostgreSQL::Test::Cluster;
use PostgreSQL::Test::Utils;
use Test::More;

my $node = PostgreSQL::Test::Cluster->new('crash_recovery');
$node->init;
$node->append_conf(
	'postgresql.conf', q{
shared_preload_libraries = 'credcheck'
credcheck.password_reuse_history = 3
checkpoint_timeout = 1h
});
$node->start;
$node->safe_psql(
	'postgres', q{
CREATE EXTENSION credcheck;
CREATE USER cr_a PASSWORD 'Passw0rd_a1';
CREATE USER cr_drop PASSWORD 'Passw0rd_d1';
CREATE USER cr_trim PASSWORD 'Passw0rd_t1';
CHECKPOINT;
});

# date changed, then another password
$node->safe_psql('postgres', q{CREATE USER cr_u PASSWORD 'Passw0rd_u1'});
$node->safe_psql('postgres',
	q{SELECT pg_password_history_timestamp('cr_u', '2020-01-01')});
$node->safe_psql('postgres', q{ALTER USER cr_u PASSWORD 'Passw0rd_u2'});
# rename, then another role with the old name
$node->safe_psql('postgres', q{ALTER USER cr_a RENAME TO cr_b});
$node->safe_psql('postgres', q{CREATE USER cr_a PASSWORD 'Passw0rd_a2'});
# back and forth
$node->safe_psql('postgres', q{ALTER USER cr_b RENAME TO cr_c});
$node->safe_psql('postgres', q{ALTER USER cr_c RENAME TO cr_b});
# drop, then a role with the same name
$node->safe_psql('postgres', q{DROP USER cr_drop});
$node->safe_psql('postgres', q{CREATE USER cr_drop PASSWORD 'Passw0rd_d2'});
# oldest passwords removed
$node->safe_psql('postgres', "ALTER USER cr_trim PASSWORD 'Passw0rd_t$_'")
  foreach (2 .. 6);

my $list = 'SELECT rolename, password_date, password_hash '
  . 'FROM pg_password_history ORDER BY rolename, password_date, password_hash';
my $before = $node->safe_psql('postgres', $list);
is(scalar(split(/\n/, $before)), 8, 'expected number of entries');

$node->stop('immediate');
$node->start;
is($node->safe_psql('postgres', $list),
	$before, 'the history is the same after a crash recovery');

$node->stop;
done_testing();
