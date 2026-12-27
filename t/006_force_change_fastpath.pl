# A session that must change its password first must not be able to execute a
# function with the function call sub-protocol (fastpath), which does not go
# through the executor and utility hooks. psql can not send this message, so
# the test speaks the protocol itself.

use strict;
use warnings FATAL => 'all';

use IO::Socket::INET;
use IO::Socket::UNIX;
use PostgreSQL::Test::Cluster;
use PostgreSQL::Test::Utils;
use Test::More;

my $node = PostgreSQL::Test::Cluster->new('fastpath');
$node->init;
$node->append_conf('postgresql.conf',
	"shared_preload_libraries = 'credcheck'\n");
$node->start;

$node->safe_psql(
	'postgres', q{
CREATE FUNCTION fp_secret() RETURNS text LANGUAGE plpgsql AS
	$$ BEGIN RETURN 'fastpath reached'; END $$;
CREATE USER fp_free PASSWORD 'Fr33User';
SET credcheck.password_change_first_login = on;
CREATE USER fp_forced PASSWORD 'F0rcedUser';
});
my $fnoid = $node->safe_psql('postgres', "SELECT 'fp_secret'::regproc::oid");

sub read_exact
{
	my ($sock, $len) = @_;
	my $buf = '';
	while (length($buf) < $len)
	{
		my $n = sysread($sock, $buf, $len - length($buf), length($buf));
		die 'connection closed' unless $n;
	}
	return $buf;
}

# Read the messages up to ReadyForQuery and return all their content.
sub read_until_ready
{
	my ($sock) = @_;
	my $all = '';
	while (1)
	{
		my ($type, $len) = unpack('a1 N', read_exact($sock, 5));
		my $body = $len > 4 ? read_exact($sock, $len - 4) : '';
		return $all if $type eq 'Z';
		$all .= $type . $body;
		die "connection failed: $body" if $type eq 'E' && $body =~ /FATAL/;
	}
}

sub fastpath_call
{
	my ($user) = @_;
	my $sock =
	  $node->host =~ m{^/}
	  ? IO::Socket::UNIX->new(Peer => $node->host . '/.s.PGSQL.' . $node->port)
	  : IO::Socket::INET->new(
		PeerAddr => $node->host,
		PeerPort => $node->port);
	die "can not connect: $!" unless $sock;

	my $params = "user\0$user\0database\0postgres\0\0";
	syswrite($sock, pack('N N', 8 + length($params), 196608) . $params);
	read_until_ready($sock);

	# function OID, no argument format, no argument, text result
	my $call = pack('N n n n', $fnoid, 0, 0, 0);
	syswrite($sock, 'F' . pack('N', 4 + length($call)) . $call);
	my $answer = read_until_ready($sock);
	close($sock);
	return $answer;
}

like(fastpath_call('fp_free'), qr/fastpath reached/,
	'fastpath call works for a normal user');

my $answer = fastpath_call('fp_forced');
unlike($answer, qr/fastpath reached/,
	'fastpath call is not executed when a password change is forced');
like($answer, qr/you must change your password first/,
	'and the expected error is returned');

$node->safe_psql(
	'postgres', q{ALTER USER fp_forced PASSWORD 'Ch4ngedPwd'},
	extra_params => [ '--username', 'fp_forced' ]);
like(fastpath_call('fp_forced'), qr/fastpath reached/,
	'fastpath call works once the password is changed');

# A login event trigger has no query string either, it must not be blocked.
SKIP:
{
	skip 'login event triggers require PostgreSQL 17 or later', 1
	  if $node->safe_psql('postgres', 'SHOW server_version_num') < 170000;
	$node->safe_psql('postgres', slurp_file('event_trigger.sql'));
	$node->safe_psql('postgres',
		'ALTER USER fp_free SET credcheck_internal.force_change_password = on');
	my ($rc, $out, $err) = $node->psql(
		'postgres', 'SHOW server_version_num',
		extra_params => [ '--username', 'fp_free' ]);
	is($rc, 0, "a forced user can log in with a login event trigger");
}

$node->stop;
done_testing();
