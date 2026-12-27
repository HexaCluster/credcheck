# Password masking in the server log: strings with backslash escapes when
# standard_conforming_strings is off (issue #101), and CONTEXT line of an error
# raised by a statement executed in PL/pgSQL (issue #109).

use strict;
use warnings FATAL => 'all';

use PostgreSQL::Test::Cluster;
use PostgreSQL::Test::Utils;
use Test::More;

my $node = PostgreSQL::Test::Cluster->new('masking_context');
$node->init;
$node->append_conf('postgresql.conf',
	"shared_preload_libraries = 'credcheck'\nlog_statement = 'all'\n");
$node->start;
$node->safe_psql('postgres', 'CREATE EXTENSION credcheck');
$node->safe_psql('postgres', 'CREATE USER masked');

# Execute a script, whatever its result, and return what it has logged.
sub logged
{
	my ($sql) = @_;
	my $offset = -s $node->logfile;
	$node->psql('postgres', $sql, on_error_stop => 0);
	return substr(slurp_file($node->logfile), $offset);
}

SKIP:
{
	skip 'standard_conforming_strings is always on since PostgreSQL 19', 4
	  if $node->safe_psql('postgres', 'SHOW server_version_num') >= 190000;

	my $off = "SET standard_conforming_strings = off;\n"
	  . "SET escape_string_warning = off;\n";
	my $log = logged($off . q{ALTER USER masked PASSWORD 'Scs0ff\'Tail1' VALID UNTIL 'infinity';});
	like($log, qr/ALTER USER masked PASSWORD '\.+' VALID UNTIL 'infinity'/,
		'the statement is logged with the password masked');
	unlike($log, qr/Tail1/, 'nothing is left after an escaped quote');

	$log = logged($off . q{SELECT pg_check_password('masked', 'Scs0ff\'Tail2');});
	unlike($log, qr/Tail2/, 'the same for pg_check_password()');
	$log = logged($off
		  . q{DO 'BEGIN ALTER USER masked PASSWORD \'Scs0ffTail3\'; END';});
	unlike($log, qr/Tail3/, 'the same for a statement inside a string');
}

# The statement of the CONTEXT line is between double quotes. Creating a role
# that already exists is an error.
my %context = (
	'static statement' =>
	  q{DO $$ BEGIN CREATE ROLE masked PASSWORD 'C0ntextPwd'; END $$;},
	'dynamic statement' =>
	  q{DO $$ BEGIN EXECUTE 'CREATE ROLE masked PASSWORD ''C0ntextPwd'''; END $$;},
	'nested statement' =>
	  q{DO $$ BEGIN EXECUTE 'DO ''BEGIN CREATE ROLE masked PASSWORD ''''C0ntextPwd''''; END'''; END $$;},
	'identifier with a quote' =>
	  q{DO $$ BEGIN CREATE ROLE masked ADMIN "it's" PASSWORD 'C0ntextPwd'; END $$;},
	'dollar quoting' =>
	  q{DO $$ BEGIN CREATE ROLE masked PASSWORD $a$C0ntextPwd$a$; END $$;},
	'escape string' =>
	  q{DO $$ BEGIN EXECUTE $a$DO E'BEGIN CREATE ROLE masked PASSWORD \'C0ntextPwd\'; END'$a$; END $$;},
	'comment before the value' =>
	  q{DO $$ BEGIN CREATE ROLE masked PASSWORD /* new */ 'C0ntextPwd'; END $$;},
	'pg_check_password' =>
	  q{SET credcheck.password_min_length = 20; DO $$ BEGIN PERFORM pg_check_password('masked', 'C0ntextPwd'); END $$;},
);
foreach my $name (sort keys %context)
{
	my $log = logged($context{$name});
	like($log, qr/CONTEXT:/, "$name: a context is logged");
	unlike($log, qr/C0ntextPwd/, "$name: without the password");
	like($log, qr/inline_code_block line \d+ at/, "$name: the end is kept");
}

$node->stop;
done_testing();
