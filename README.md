## credcheck - PostgreSQL username/password checks

- [credcheck - PostgreSQL username/password checks](#credcheck---postgresql-usernamepassword-checks)
	- [Description](#description)
	- [Installation](#installation)
	- [Checks](#checks)
	- [Password reuse policy](#password-reuse-policy)
	- [Authentication failure ban](#authentication-failure-ban)
	- [Authentication delay](#authentication-delay)
    - [Login time restrictions](#login-time-restrictions)
	- [Force password change](#force-password-change)
	- [Prohibit password changes](#disallow-password-change)
    - [Password masking in logs](#password-masking-in-logs)
	- [Warning before password expire](#warning-before-password-expire)
	- [Password masking in logs](#password-masking-in-logs)
	- [Last login information](#last-login-information)
    - [Using max_auth_failure with PgBouncer](#using-max-auth-failure-with-pgbouncer)
	- [Examples](#examples)
	- [Limitations](#limitations)
	- [Authors](#authors)
	- [License](#license)
	- [Credits](#credits)


### [Description](#description)

The `credcheck` PostgreSQL extension provides few general credential checks, which will be evaluated during the user creation, during the password change and user renaming. By using this extension, we can define a set of rules:

- allow a specific set of credentials
- reject a certain type of credentials
- deny password that can be easily cracked
- enforce use of an expiration date with a minimum of day for a password
- define a password reuse policy
- define the number of authentication failure allowed before a user is banned
- deny logins during some hours of the day or on some days of the week
- force users to change their password after first login
- throw a warning N days before when the password user is about to expire

This extension provides all the checks as configurable parameters. The default configuration settings, will not enforce any complex checks and will try to allow most of the credentials. By using `SET credcheck.<check-name> TO <some value>;` command, enforce new settings for the credential checks. The settings can only be changed by a superuser.

### [Installation](#installation)

To install the credcheck extension you need a PostgreSQL version upper than 10
but if you want to use the Password Reuse Policy feature the minimum version
required is 12.

This extension must be compiled with pgxs, so the `pg_config` tool must be
available from your PATH environment variable.

If you want to use the "deny password that can be easily cracked" feature you
need to edit the `Makefile` to enable the following lines:

	#PG_CPPFLAGS = -DUSE_CRACKLIB '-DCRACKLIB_DICTPATH="/usr/lib/cracklib_dict"'
	#SHLIB_LINK = -lcrack

Depending on your installation, you may need to install some devel packages.

	sudo yum -y install cracklib cracklib-devel cracklib-dicts words
or
	sudo apt install libpam-cracklib libcrack2-dev

You will also have to build the dictionary to be used, following your distribution:

	mkdict /usr/share/dict/* | sudo packer /usr/lib/cracklib_dict
or
	cracklib-format /usr/share/dict/* | sudo cracklib-packer /usr/lib/cracklib_dic

Once it is done, do "make", and then "sudo make install".

Append `credcheck` to `shared_preload_libraries` configuration parameter in your
`postgresql.conf` file then restart the PostgreSQL database to apply the changes.

The regression tests can be run by using the `make installcheck` command.

### [Checks](#checks)

Please find the below list of general checks, which we can enforce on credentials.

| Check                     | Type     | Description                                         | Setting Value | Accepted                    | Not Accepted                 |
|---------------------------|----------|-----------------------------------------------------|---------------|-----------------------------|------------------------------|
| username_min_length       | username | minimum length of a username                        | 4             | &check; abcd                | &#10008; abc                 |
| username_min_special      | username | minimum number of special characters                | 1             | &check; a@bc                | &#10008; abcd                |
| username_min_digit        | username | minimum number of digits                            | 1             | &check; a1bc                | &#10008; abcd                |
| username_min_upper        | username | minimum number of upper case                        | 2             | &check; aBC                | &#10008; aBc                |
| username_min_lower        | username | minimum number of lower case                        | 1             | &check; aBC                | &#10008; ABC                |
| username_min_repeat       | username | maximum number of times a character should repeat   | 2             | &check; aaBCa              | &#10008; aaaBCa             |
| username_contain_password | username | username should not contain password                | on            | &check; username - password | &#10008; username + password |
| username_contain          | username | username should contain one of these characters     | a,b,c         | &check; ade                 | &#10008; efg                 |
| username_not_contain      | username | username should not contain one of these characters | x,y,z         | &check; ade                 | &#10008; axf                 |
| username_ignore_case      | username | ignore case while performing the above checks       | on            | &check; Ade                 | &#10008; aXf                 |
| password_min_length       | password | minimum length of a password                        | 4             | &check; abcd                | &#10008; abc                 |
| password_min_length_su    | password | minimum password length for a superuser             | 8             | &check; abcdefgh            | &#10008; abcdefgh            |
| password_min_special      | password | minimum number of special characters                | 1             | &check; a@bc                | &#10008; abc                 |
| password_min_digit        | password | minimum number of digits in a password              | 1             | &check; a1bc                | &#10008; abc                 |
| password_min_upper        | password | minimum number of uppercase characters              | 1             | &check; Abc                 | &#10008; abc                 |
| password_min_lower        | password | minimum number of lowercase characters              | 1             | &check; aBC                 | &#10008; ABC                 |
| password_min_repeat       | password | maximum number of times a character should repeat   | 2             | &check; aab                 | &#10008; aaab                |
| password_contain_username | password | password should not contain password                | on            | &check; password - username | &#10008; password + username |
| password_contain          | password | password should contain these characters            | a,b,c         | &check; ade                 | &#10008; xfg                 |
| password_not_contain      | password | password should not contain these characters        | x,y,z         | &check; abc                 | &#10008; axf                 |
| password_ignore_case      | password | ignore case while performing above checks           | on            | &check; Abc                 | &#10008; aXf                 |
| password_valid_until      | password | force use of VALID UNTIL clause in CREATE ROLE statement with a minimum number of days or set it automatically to now() + password_valid_until days in the CREATE/ALTER ROLE statements when the password is changed and no VALID UNTIL clause is present | 60             | &check; CREATE ROLE abcd VALID UNTIL (now()+'3 months'::interval)::date | &#10008; CREATE ROLE abcd LOGIN; |
| password_valid_until_su   | password | same as above but applies to superuser only | 30             | &check; CREATE ROLE abcd VALID UNTIL (now()+'2 months'::interval)::date | &#10008; CREATE ROLE abcd LOGIN; |
| password_valid_min        | password | number of days used for the VALID UNTIL clause of newly created roles (CREATE ROLE). When greater than zero it overrides password_valid_until at role creation only, so new roles can be forced to change their password quickly while existing roles that change their password keep the password_valid_until window. When set to 0 (default) CREATE ROLE keeps using password_valid_until | 0 (disabled)   | &check; CREATE ROLE abcd VALID UNTIL (now()+'5 days'::interval)::date | &#10008; CREATE ROLE abcd VALID UNTIL (now()+'2 days'::interval)::date; |
| password_valid_max        | password | force use of VALID UNTIL clause in CREATE ROLE statement with a maximum number of days   | 365             | &check; CREATE ROLE abcd VALID UNTIL (now()+'6 months'::interval)::date | &#10008;  CREATE ROLE abcd VALID UNTIL (now()+'2 years'::interval)::date; |
| password_valid_warn       | password | emit a warning N days before the password is about to expire | 0 (disabled) |  |  |
| password_valid_warning | password | throw a warning N days before the password expires | 0 (disabled) |  |  |
| password_change_first_login | password | force the user to change his password at first login | false (disabled) |  |  |

Lengths and counts are expressed in characters of the database encoding, so
a multibyte character such as `ф` or `é` in a UTF8 database counts as one
character for the length and repeat rules. For the character class rules, a
multibyte letter is an uppercase or lowercase character when the case mapping
of the database collation changes it (as `upper()` and `lower()` do), and any
other multibyte character counts as one special character; digits are the
ASCII digits only. The `*_ignore_case` settings lowercase following the
database collation too.

There is also the `credcheck.whitelist` GUC that can be used to set a comma separated list of username to exclude from the password policy check. For example:
```
credcheck.whitelist = 'admin,supuser'
```
will disable any credcheck policy for password change of users named `admin` or `supuser`.

In all `credcheck.whitelist*` settings the names are read like SQL identifiers:
they are converted to lower case unless they are double quoted. The role
`"MyApp"` must be written `credcheck.whitelist = '"MyApp"'`.

To only exempt some roles from the password expiration policy while still
enforcing the other password checks (length, special characters, reuse, ...),
use the `credcheck.whitelist_password_valid` GUC instead, see below.

The policy also applies to the statements executed by the background workers
that run the SQL of a user, for example with `pg_cron` or `pg_dbms_job`.

To disable password policy checks for changes done by a superuser, enable GUC `credcheck.superuser_nocheck`.

### [Last login information](#last-login-information)

This feature is a last-login history modelled on the Unix last(1)/wtmp.
Records user sessions (name, login time, duration, backend pid, source
IP and port, and optionally the last SQL query) plus PostgreSQL
boot/shutdown/crash markers. To enable this feature set `credcheck.lastlog`
to `on`.

The history ring lives in a mmap file in the data directory, so writes
go through the kernel page cache and survive a postmaster crash. A dedicated
background worker msync()s periodically at `credcheck.lastlog_flush_interval`
seconds (default 0, at shutdown only) and writes the clean-shutdown marker on
SIGTERM; an unclean previous shutdown is detected at startup and recorded as
a crash record. Live sessions are kept in anonymous shared memory and finalized
into the ring at backend exit.

Number of records kept in the lastlog history ring is 1024 by default, it can be
changed with `credcheck.lastlog_max` and should be upper than max_connections.
The records are kept when `credcheck.lastlog_max` or `credcheck.lastlog_query_size`
is changed; if the new size is too small the oldest ones are removed.

New GUCs:
credcheck.lastlog_query_size, credcheck.lastlog_track_query,

A view `pg_lastlog` over `credcheck_lastlog()` allows to look at the history. It
is visible by the superusers and the members of `pg_read_all_stats`, who can
also see the last query of all users when `credcheck.lastlog_track_query` is on.

```
contrib_regression=# select * from pg_lastlog;
   type   | username |  pid   | client_addr | client_port |          login_time           |          logout_time          |    duration     |      state      | query 
----------+----------+--------+-------------+-------------+-------------------------------+-------------------------------+-----------------+-----------------+-------
 user     | gilles   | 148483 | [local]     |           0 | 2026-09-09 16:59:07.765016+02 |                               | 00:00:14.202368 | still connected | 
 user     | gilles   | 148481 | [local]     |           0 | 2026-09-09 16:59:07.171284+02 | 2026-09-09 16:59:07.174723+02 | 00:00:00.003439 | disconnected    | 
[...]
 user     | gilles   | 145047 | [local]     |           0 | 2026-09-09 15:36:34.346523+02 | 2026-09-09 15:36:34.368934+02 | 00:00:00.022411 | disconnected    | 
 user     | postgres | 144982 | [local]     |           0 | 2026-09-09 15:36:30.786325+02 | 2026-09-09 15:36:30.788083+02 | 00:00:00.001758 | disconnected    | 
 user     | postgres | 144977 | [local]     |           0 | 2026-09-09 15:36:30.273365+02 | 2026-09-09 15:36:30.275044+02 | 00:00:00.001679 | disconnected    | 
 user     | postgres | 144974 | [local]     |           0 | 2026-09-09 15:36:29.757562+02 | 2026-09-09 15:36:29.762573+02 | 00:00:00.005011 | disconnected    | 
 boot     |          | 144960 |             |             | 2026-09-09 15:36:28.674986+02 |                               |                 | boot            | 
 shutdown |          |        |             |             | 2026-09-09 15:36:28.490285+02 |                               |                 | shutdown        | 
```

It is also possible to store the last query executed by the user by enabling
`credcheck.lastlog_track_query`. This is the last statement sent by the client,
utility statements included: when a query string holds several statements
only the one being executed is kept, and statements executed by a function
are not recorded. Passwords are masked as in the server log (see
[Password masking in logs](#password-masking-in-logs)). The query is truncated
by default at 1024 bytes but this size can be increased using
`credcheck.lastlog_query_size`.

### [Using max_auth_failure with PgBouncer](#using-max-auth-failure-with-pgbouncer)

#### Why the counter is bypassed

credcheck counts authentication failures only for connections that reach
PostgreSQL. With `auth_query` (or a userlist), PgBouncer fetches the password
hash and **verifies the password itself**; a wrong password fails inside
PgBouncer and no client connection is ever attempted against PostgreSQL. The
hook never fires, so nothing is counted and no ban is set. This cannot be
intercepted from inside PostgreSQL — the failure happens in another process.

credcheck provides two functions so the PgBouncer edge can feed failures into
credcheck's own ban state (one `credcheck.max_auth_failure` threshold governs
both direct and pooled connections) and enforce bans through `auth_query`.

#### SQL functions

- `credcheck_record_auth_failure(username name) returns int`
  Report one failure; credcheck applies `credcheck.max_auth_failure` and bans at
  the threshold. Returns the new count, or 0 when nothing was recorded (feature
  disabled, role whitelisted or unknown, cache full). REVOKEd from PUBLIC: GRANT
  EXECUTE to the reporting role only, it does not need to be a superuser.
- `credcheck_is_banned(username name) returns bool`
  True once the role is banned. Follows the same rules as a direct connection:
  roles in `credcheck.whitelist_auth_failure` are never banned, and with
  `credcheck.reset_superuser` the bootstrap superuser is not reported as banned.
  Read-only, REVOKEd from PUBLIC.

Existing `pg_banned_role` (view) and `pg_banned_role_reset(name)` are reused for
inspection and unban.

##### 1. Enforce bans at the edge (auth_query)

Make the auth_query function refuse a banned role so PgBouncer denies it:

```sql
-- owned by a role allowed to read pg_authid (SECURITY DEFINER)
CREATE FUNCTION public.pgbouncer_auth(i_user text)
RETURNS TABLE(uname text, phash text)
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
  SELECT rolname::text, rolpassword::text
  FROM pg_authid
  WHERE rolname = i_user
    AND rolcanlogin
    AND NOT public.credcheck_is_banned(i_user::name)
$$;
REVOKE ALL ON FUNCTION public.pgbouncer_auth(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.pgbouncer_auth(text) TO <pgbouncer_auth_user>;
```

Replace `public.credcheck_is_banned` if credcheck is installed in another schema.

Because `pgbouncer_auth()` is SECURITY DEFINER, `credcheck_is_banned()` is
executed with the privileges of the function owner: if the owner is not a
superuser, `GRANT EXECUTE ON FUNCTION credcheck_is_banned(name)` to the owner,
not to `<pgbouncer_auth_user>`.

pgbouncer.ini:
```
auth_query = SELECT uname, phash FROM public.pgbouncer_auth($1)
```

Note: PgBouncer caches auth_query results, so enforcement takes effect on the
next cache refresh / reconnect, not instantly.

#### 2. Count failures at the edge (fail2ban example)

credcheck cannot see the failures, so they must be reported from where they
occur. Point fail2ban at the PgBouncer log.

Filter (adjust the regex to your PgBouncer version's log format):
```
# /etc/fail2ban/filter.d/pgbouncer-credcheck.conf
[Definition]
failregex = login failed: .*"?<F-USER>[^"@ ]+</F-USER>"?@<HOST>
            password authentication failed for user "?<F-USER>[^"]+</F-USER>"?
```

Action — report each failure to credcheck. The query must be sent on the standard
input of psql: variables like `:'u'` are not replaced with the option `-c`.
```
# /etc/fail2ban/action.d/credcheck-report.conf
[Definition]
actionban = echo "SELECT credcheck_record_auth_failure(:'u')" | \
              psql "host=PGHOST port=5432 user=f2b_reporter dbname=postgres" \
              -X -q -v ON_ERROR_STOP=1 -v u="<F-USER>"
actionunban =
```

Leave `actionunban` empty: credcheck owns both the threshold and the ban. An
unban action calling `pg_banned_role_reset()` would clear the role's failure
counter each time fail2ban's `bantime` expires, so the counter could never reach
`credcheck.max_auth_failure` unless all failures happen within one `bantime`.
Unban roles with `pg_banned_role_reset()` as described above.

Grant the reporter role (in the database where credcheck is installed):
```sql
CREATE ROLE f2b_reporter LOGIN PASSWORD '...';
GRANT EXECUTE ON FUNCTION credcheck_record_auth_failure(name) TO f2b_reporter;
```

In the jail, set `maxretry = 1` so every failure is forwarded and credcheck owns
the threshold via `credcheck.max_auth_failure`, and keep `bantime` short (a few
seconds): while an address is banned, fail2ban does not run the ban action again
for new failures from it, so those failures would not be reported.

Limitation: a successful login through PgBouncer does not reach PostgreSQL
either, so it does not reset the failure counter as a direct successful login
does; failures reported for a role accumulate until it is banned or reset with
`pg_banned_role_reset()`.

### [Examples](#examples)

Let us start with a simple check as every username should be of length minimum 4 characters.

```
postgres=# SHOW credcheck.username_min_length;
 credcheck.username_min_length 
-------------------------------
 4
(1 row)

postgres=# CREATE USER abc WITH PASSWORD 'pass';
ERROR:  username length should match the configured credcheck.username_min_length

postgres=# CREATE USER abcd WITH PASSWORD 'pass';
CREATE ROLE
```

Let us enforce an another check as every username should contain a special character in it.

```
postgres=# SHOW credcheck.username_min_special;
 credcheck.username_min_special 
--------------------------------
 1
(1 row)

postgres=# CREATE USER abcd WITH PASSWORD 'pass';
ERROR:  username does not contain the configured credcheck.username_min_special characters

postgres=# CREATE USER abcd$ WITH PASSWORD 'pass';
CREATE ROLE
```

Let us add one more check to the username, where username should not contain more than 1 adjacent repeat character.


```
postgres=# show credcheck.username_min_repeat ;
 credcheck.username_min_repeat 
-------------------------------
 1
(1 row)

postgres=# CREATE USER week$ WITH PASSWORD 'pass';
ERROR:  username characters are repeated more than the configured credcheck.username_min_repeat times

postgres=# CREATE USER weak$ WITH PASSWORD 'pass';
CREATE ROLE

postgres=# SHOW credcheck.username_min_repeat ;
 credcheck.username_min_repeat 
-------------------------------
 2
(1 row)

postgres=# CREATE USER week$ WITH PASSWORD 'pass';
CREATE ROLE
```

Now, let us add some checks for the password.
Let us start with a check as a password should not contain these characters (!@=$#).

```
postgres=# SHOW credcheck.password_not_contain ;
 credcheck.password_not_contain 
--------------------------------
 !@=$#
(1 row)

postgres=# CREATE USER abcd$ WITH PASSWORD 'p@ss';
ERROR:  password does contain the configured credcheck.password_not_contain characters

postgres=# CREATE USER abcd$ WITH PASSWORD 'pass';
CREATE ROLE
```

Let us add another check for the password as, the password should not contain username.

```
postgres=# SHOW credcheck.password_contain_username ;
 credcheck.password_contain_username 
-------------------------------------
 on
(1 row)

postgres=# CREATE USER abcd$ WITH PASSWORD 'abcd$xyz';
ERROR:  password should not contain username

-- OK, ignore case is disabled
postgres=# CREATE USER abcd$ WITH PASSWORD 'ABCD$xyz';
CREATE ROLE

postgres=# CREATE USER abcd$ WITH PASSWORD 'axyz';
CREATE ROLE
```

Let us make checks as to ignore the case.

```
postgres=# SHOW credcheck.password_ignore_case;
 credcheck.password_ignore_case 
--------------------------------
 on
(1 row)

postgres=# CREATE USER abcd$ WITH PASSWORD 'ABCD$xyz';
ERROR:  password should not contain username

postgres=# CREATE USER abcd$ WITH PASSWORD 'A$xyz';
CREATE ROLE
```

Let us add one final check to the password as the password should not contain any adjacent repeated characters.

```
postgres=# SHOW credcheck.password_min_repeat ;
 credcheck.password_min_repeat 
-------------------------------
 3
(1 row)

postgres=# CREATE USER abcd$ WITH PASSWORD 'straaaangepaasssword';
ERROR:  password characters are repeated more than the configured credcheck.password_min_repeat times

postgres=# CREATE USER abcd$ WITH PASSWORD 'straaangepaasssword';
CREATE ROLE
```

credcheck can also enforce the use of an expiration date for the password by checking option VALID UNTIL used in CREATE or ALTER ROLE.
```
postgres=# SET credcheck.password_valid_until = 30;
SET

postgres=# SET credcheck.password_valid_max = 180;
SET

postgres=# CREATE USER abcd$;
ERROR:  require a VALID UNTIL option with a date older than 30 days

postgres=# CREATE USER abcd$ VALID UNTIL '2022-12-21';
ERROR:  require a VALID UNTIL option with a date older than 30 days

postgres=# ALTER USER abcd$ VALID UNTIL '2022-12-21';
ERROR:  require a VALID UNTIL option with a date older than 30 days

postgres=# ALTER USER abcd$ VALID UNTIL '2025-12-21';
ERROR:  require a VALID UNTIL option with a date not beyond 180 days
```
When a user change its password and a VALID UNTIL clause is not set, credcheck
will set the valid until date to `now() + credcheck.password_valid_until`

The `credcheck.password_valid_min` setting can be used to give newly created
roles a shorter VALID UNTIL window than the one applied when an existing role
changes its password. When it is greater than zero, it overrides
`credcheck.password_valid_until` for `CREATE ROLE` statements only. This is
handy to force new users to change their password within a few days, for
example when the client tool (DBeaver, pgAdmin, ...) does not support
`credcheck.password_change_first_login`:
```
postgres=# SET credcheck.password_valid_min = 5;    -- new roles: 5 days
postgres=# SET credcheck.password_valid_until = 365; -- password changes: 1 year
postgres=# SET credcheck.password_valid_max = 370;   -- never beyond ~1 year

-- new role, no VALID UNTIL given: automatically set to now() + 5 days
postgres=# CREATE USER remi PASSWORD 'FirstPass1';

-- when remi later changes its password without a VALID UNTIL clause,
-- credcheck sets it to now() + 365 days instead of 5.
postgres=# ALTER USER remi PASSWORD 'ChosenPass1';
```
When `credcheck.password_valid_min` is left to 0 (the default), `CREATE ROLE`
keeps using `credcheck.password_valid_until` exactly as before.

Some roles, typically application or service accounts, must have a password
that never expires while still being subject to the password complexity rules.
The `credcheck.whitelist_password_valid` setting (comma separated list of role
names, superuser only) exempts the listed roles from the whole VALID UNTIL
policy (`credcheck.password_valid_until`, `credcheck.password_valid_min` and
`credcheck.password_valid_max`): no VALID UNTIL clause is added automatically
and any VALID UNTIL value, `'infinity'` included, is accepted in `CREATE ROLE`
and `ALTER ROLE`. All other credcheck checks still apply to these roles.
```
postgres=# SET credcheck.password_valid_until = 30;
postgres=# SET credcheck.password_valid_max = 180;
postgres=# SET credcheck.password_min_length = 12;
postgres=# SET credcheck.whitelist_password_valid = 'appuser';

-- no expiration date is set for appuser
postgres=# CREATE USER appuser PASSWORD 'AppPassword123';
CREATE ROLE

postgres=# ALTER USER appuser VALID UNTIL 'infinity';
ALTER ROLE

-- but the password policy is still enforced
postgres=# ALTER USER appuser PASSWORD 'short';
ERROR:  password length should match the configured credcheck.password_min_length (12)
```
Adding a role to this list does not modify an expiration date already stored
for that role; use `ALTER ROLE ... VALID UNTIL 'infinity'` to clear it.

If you have enabled the use of cracklib to check the easiness of a password
you could have this kind of messages:
```
postgres=# CREATE USER my_easy_password with password 'pass123';
ERROR:  password is easily cracked
```

### [Password reuse policy](#password-reuse-policy)

PostgreSQL supports natively password expiration, all other kinds of password policy enforcement comes with extensions.
With the credcheck extension, password can be forced to be of a certain length, contain amounts of various types of characters and be checked against the user account name itself.

But one thing was missing, there was no password reuse policy enforcement. That mean that when user were required to change their password, they could just reuse their current password!

The credcheck extension adds the "Password Reuse Policy" in release 1.0. To used this feature, the credcheck extension MUST be added to `shared_preload_libraries` configuration option.

All users passwords are historicized in shared memory together with the timestamps of when these passwords were set. The passwords history is saved into a file named `$PGDATA/pg_password_history` to be reloaded in shared memory at startup. This file must be part of your backups if you don't want to loose the password history, hopefully pg_basebackup will take care of it. Starting from PostgreSQL 15, the password history is also replication-aware: a custom WAL resource manager ships every mutation (add, remove, rename, reset, timestamp update) to standbys through the usual WAL streaming, so the history stays consistent across a primary/replica setup and survives a failover. Passwords are stored and compared as sha256 hashes, never in plain text. From PostgreSQL 14, the hash is an HMAC-SHA256 salted with the OID of the role, so the same password gives a different hash for each role and the history still applies after `ALTER ROLE ... RENAME`. Up to credcheck 6.0 the salt was the role name: such entries are still checked until they leave the history, but they no longer match once the role has been renamed. Before PostgreSQL 14 the hash is not salted.

The password history follows the transactions. The changes made by `CREATE ROLE`,
`ALTER ROLE ... PASSWORD`, `ALTER ROLE ... RENAME` and `DROP ROLE` are only
applied to the history, and written to the WAL, when the transaction commits:

* a rolled back transaction, a `ROLLBACK TO SAVEPOINT` or a PL/pgSQL exception
  block leaves no trace in the history, old entries are not removed either;
* until the commit, the changes are only visible to the transaction that made
  them: its own password checks take them into account (setting the same new
  password twice is rejected, `DROP ROLE` then `CREATE ROLE` of the same name
  starts a new history) but the `pg_password_history` view shows the committed
  history only;
* a transaction that changed the history can not be prepared with
  `PREPARE TRANSACTION`;
* a password change waits for the end of a transaction that has already
  changed the password of the same role, instead of failing with a
  "tuple concurrently updated" error, so that it is checked against the
  committed history.

The functions `pg_password_history_reset()` and `pg_password_history_timestamp()`
are not transactional, they change the history immediately.

The password history size is set to 65535 records by default and can be adjusted using the `credcheck.history_max_size` configuration directive. Change of this GUC require a PostgreSQL restart, the entries of the history are kept; if the new size is lower than the number of entries the oldest ones are removed. When the history is full, the oldest password of the role that has the most entries is removed to save a new one and a message is written to the log. One record in the history takes 144 bytes, so the default is to allocate around 10 MB of additional shared memory for the password history.

Two settings allow to control the behavior of this feature:

* `credcheck.password_reuse_history`: number of distinct passwords set before a password can be reused.
* `credcheck.password_reuse_interval`: amount of time it takes before a password can be reused again.

The default value for these settings are 0 which means that all password reuse policies are disabled.

The password history consists of passwords a user has been assigned in the past. credcheck can
restrict new passwords from being chosen from this history:

* If an account is restricted on the basis of number of password changes, a new password cannot be chosen from the `password_reuse_history` most recent passwords. For example, minimum number of password changes is set to 3, a new password cannot be the same as any of the most recent 3 passwords.

* If an account is restricted based on time elapsed, a new password cannot be chosen from passwords in the history that are newer than `password_reuse_interval` days. For example, if the password reuse interval is set to 365, a new password must not be among those previously chosen within the last year. 

To be able to list the content of the history a view is provided in the database you have created
the credcheck extension. The view is named `public.pg_password_history`. This view is visible by the superusers and the members of `pg_read_all_stats` (`pg_monitor` included). The column `password_hash` is only shown to the superusers, it is NULL for the others: these hashes are much easier to break than the passwords stored in `pg_authid`.

A superuser can also reset the content of the password history by calling a function named `public.pg_password_history_reset()`. If it is called without an argument, all the passwords history will be cleared. To only remove the records registered for a single user, just pass his name as parameter. This function returns the number of records removed from the history.

Example:
```
SET credcheck.password_reuse_history = 2;
CREATE USER credtest WITH PASSWORD 'H8Hdre=S2';
ALTER USER credtest PASSWORD 'J8YuRe=6O';
SELECT rolename, password_hash FROM pg_password_history WHERE rolename = 'credtest' ORDER BY password_date;
 rolename |                          password_hash
----------+------------------------------------------------------------------
 credtest | 7488570b80076cf9da26644d5eeb316c4768ff5bee7bf319344e7bb328032098
 credtest | e61e58c22aa6bf31a92b385932f7d0e4dbaba24fa3fdb2982510d6c72a961335
(2 rows)

-- fail, the credential is still in the history
ALTER USER credtest PASSWORD 'J8YuRe=6O';
ERROR:  Cannot use this credential following the password reuse policy

-- Reset the password history
SELECT pg_password_history_reset();
 pg_password_history_reset
---------------------------
                         2
(1 row)
```

Example for password reuse interval:
```
SET credcheck.password_reuse_history = 1;
SET credcheck.password_reuse_interval = 365;
-- Add a new password in the history and set its age to 100 days
ALTER USER credtest PASSWORD 'J8YuRe=6O';
SELECT pg_password_history_timestamp('credtest', now()::timestamp - '100 days'::interval);
 pg_password_history_timestamp
-------------------------------
                             1
(1 row)

SELECT * FROM pg_password_history WHERE rolename = 'credtest';
 rolename |         password_date         |                          password_hash                           
----------+-------------------------------+------------------------------------------------------------------
 credtest | 2022-12-15 13:41:06.736775+03 | c38cf85ca6c3e5ee72c09cf0bfb42fb29b0f0a3e8ba335637941d60f86512508
(1 row)

-- fail, the password is in the history for less than 1 year
ALTER USER credtest PASSWORD 'J8YuRe=6O';
ERROR:  Cannot use this credential following the password reuse policy
-- Change the age of the password to exceed the 1 year interval
SELECT pg_password_history_timestamp('credtest', now()::timestamp - '380 days'::interval);
 pg_password_history_timestamp
-------------------------------
                             2
(1 row)

-- success, the old password present in the history has expired and will be removed
ALTER USER credtest PASSWORD 'J8YuRe=6O';
SELECT rolename, password_hash FROM pg_password_history WHERE rolename = 'credtest';
 rolename |         password_date         |                          password_hash                           
----------+-------------------------------+------------------------------------------------------------------
 credtest | 2023-03-25 13:42:37.387629+03 | c38cf85ca6c3e5ee72c09cf0bfb42fb29b0f0a3e8ba335637941d60f86512508
(1 row)
```

Function `pg_password_history_timestamp()` is provided for testing purpose only and allow a superuer
to change the timestamp of all registered passwords in the history.

### [Authentication failure ban](#authentication-failure-ban)

PostgreSQL doesn't have any mechanism to limit the number of authentication failure attempt before the user being banned.  With the credcheck extension, after an amount of authentication failure defined by configuration directive `credcheck.max_auth_failure` the user can be banned and never connect anymore even if it gives the right password later.

The credcheck extension adds the "Authentication failure ban" feature in release 2.0. To used this feature, the credcheck extension MUST be added to `shared_preload_libraries` configuration option.

All users authentication failures are registered in shared memory with the timestamps of when the user have been banned. The authentication failures history is saved into memory only, that mean that the history is lost at PostgreSQL restart. I have not seen the interest to restore the cache at startup

The authentication failure cache size is set to 1024 records by default and can be adjusted using the `credcheck.auth_failure_cache_size` configuration directive. Change of this GUC require a PostgreSQL restart. When the cache is full, the entry of a role that is not banned is removed to record the failure of another role: the oldest one among those with the lowest number of failures. The banned roles are never removed from the cache; if it only contains banned roles the failures of the other roles are not recorded and a message is written to the log.

Two settings allow to control the behavior of this feature:

* `credcheck.max_auth_failure`: number of authentication failure allowed for a user before being banned.
* `credcheck.reset_superuser` : force superuser to not be banned or reset a banned superuser when set to true.

The default value for the first setting is `0` which means that the authentication failure ban feature is disabled.
The default value for the second setting is `false` which means that `postgres` superuser can be banned.

In case the `postgres` superuser was banned, he can not logged anymore. If there is no other superuser account that can be used to reset the record of the banned superuser, set the `credcheck.reset_superuser`configuration directive to `true` into postgresql.conf file and send the SIGHUP signal to the PostgreSQL process pid so that it will reread the configuration. Next time the superuser will try to connect, its authentication failure cache entry will be removed.

Example: `kill -1 1234`

A superuser can also reset the content of the banned user cache by calling a function named `public.pg_banned_role_reset()`. If it is called without an argument, all the banned cache will be cleared. To only remove the record registered for a single user, just pass his name as parameter. This function returns the number of records removed from the cache. A restart of PostgreSQL also clear the cache.

Example:
```
$ psql -h localhost -U toban_user -d gilles
Password for user toban_user: 
psql: error: connection to server at "localhost" (127.0.0.1), port 5432 failed: FATAL:  password authentication failed for user "toban_user"
connection to server at "localhost" (127.0.0.1), port 5432 failed: FATAL:  password authentication failed for user "toban_user"

$ psql -h localhost -U toban_user -d gilles
Password for user toban_user: 
psql: error: connection to server at "localhost" (127.0.0.1), port 5432 failed: FATAL:  password authentication failed for user "toban_user"
connection to server at "localhost" (127.0.0.1), port 5432 failed: FATAL:  password authentication failed for user "toban_user"

$ psql -h localhost -U toban_user -d gilles
Password for user toban_user: 
psql: error: connection to server at "localhost" (127.0.0.1), port 5432 failed: FATAL:  rejecting connection, user 'toban_user' has been banned
connection to server at "localhost" (127.0.0.1), port 5432 failed: FATAL:  rejecting connection, user 'toban_user' has been banned
```
```
test=# SELECT * FROM pg_banned_role;
 roleid | failure_count |        banned_date         
--------+---------------+----------------------------
 250362 |             2 | 2023-06-09 20:33:58.490273
(1 row)

test=# SELECT pg_banned_role_reset();
 pg_banned_role_reset 
----------------------
                    1
(1 row)

test=# SELECT * FROM pg_banned_role;
 roleid | failure_count | banned_date 
--------+---------------+-------------
(0 rows)
```

and then another login attempt is allowed:
```
$ psql -h localhost -U toban_user -d gilles
Password for user toban_user: 
psql: error: connection to server at "localhost" (127.0.0.1), port 5432 failed: FATAL:  password authentication failed for user "toban_user"
connection to server at "localhost" (127.0.0.1), port 5432 failed: FATAL:  password authentication failed for user "toban_user"
```

If you want to exclude some users from being banned, like application users for example, you can set a whitelist of username that must be excluded from this behavior.
```
	credcheck.whitelist_auth_failure = 'appuser1,appuser2'
```

### [Authentication delay](#authentication-delay)

This feature allow a pause on authentication failure. Setting `credcheck.auth_delay_ms` causes the server to pause for a given number of milliseconds before reporting authentication failure. This makes brute-force attacks on database passwords more difficult. 

### [Login time restrictions](#login-time-restrictions)

Logins can be refused during some hours of the day and/or on some days of the
week, for example outside office hours or during the weekend. All roles are
concerned except those listed in a dedicated whitelist.

| Setting | Description | Example |
|---------|-------------|---------|
| `credcheck.login_denied_hours` | comma separated list of `HH:MM-HH:MM` time ranges during which logins are refused. The start of a range is included, the end is excluded, `24:00` is accepted as an end. A range can cross midnight. | `'20:00-07:00, 12:30-13:30'` |
| `credcheck.login_denied_days` | comma separated list of week days during which logins are refused: `mon`, `tue`, `wed`, `thu`, `fri`, `sat`, `sun` (or the full English day names, case insensitive). Ranges like `mon-fri` are accepted and can wrap around the end of the week, e.g. `fri-mon`. | `'sat,sun'` |
| `credcheck.whitelist_login_time` | comma separated list of roles that are never refused by these rules. | `'postgres,backup'` |

The two rules are independent: a login is refused when the current day is
denied **or** when the current time falls in one of the denied ranges. An
empty value, the default, disables the rule. For example, to refuse logins
from 8pm to 7am and the whole weekend, except for the `postgres` and
`backup` roles:
```
credcheck.login_denied_hours = '20:00-07:00'
credcheck.login_denied_days = 'sat,sun'
credcheck.whitelist_login_time = 'postgres,backup'
```

These settings can only be set in `postgresql.conf` (or with `ALTER SYSTEM`)
and take effect on configuration reload. They cannot be set per role or per
database (`ALTER ROLE ... SET`) because such settings are applied after
authentication. An invalid value is rejected at reload time.

The check is done once the user has been successfully authenticated, so a
client that fails to authenticate gets the usual authentication error and
learns nothing about the policy. A refused login reports:
```
FATAL:  rejecting connection, user 'alice' is not allowed to connect at this time
```
and the server log explains which rule matched, for example
`DETAIL:  Logins are denied on sat by credcheck.login_denied_days.`.
A refused login is neither counted as an authentication failure by
`credcheck.max_auth_failure` nor does it reset the failure counter, and it is
not recorded in the last login history.

Notes:

- Replication connections (physical and logical walsenders) are **never**
  refused, whatever the role, so standbys and logical replication
  subscribers keep working during the denied periods. Be aware that a logical
  replication connection (`replication=database`) also accepts regular SQL
  queries, logical replication subscribers need it. A role having the
  `REPLICATION` attribute, and allowed by a `replication` line of
  `pg_hba.conf`, can therefore run SQL during a denied period through such a
  connection. Grant `REPLICATION` only to dedicated replication roles and
  restrict the `replication` entries of `pg_hba.conf` accordingly.
- The current day and time are evaluated in the server timezone, the
  `timezone` setting of the PostgreSQL configuration; the timezone sent by the
  client is not taken into account. Make sure it matches the timezone the
  policy is expressed in, daylight saving time changes included.
- There is no implicit exception for superusers: add them to
  `credcheck.whitelist_login_time` if they must always be able to connect.
  If all superusers are excluded from the whitelist, nobody can connect to
  change the setting during a denied period, except through a replication
  connection; you will have to edit the configuration file and reload.
- Only new logins are checked: sessions already opened when a denied period
  starts are not terminated.
- With a connection pooler such as PgBouncer, the check applies when the pooler
  opens a server connection. A client served by an already opened server
  connection is not checked; limit `server_lifetime` and
  `server_idle_timeout` in the pooler if this matters.

### [Force password change](#force-password-change)

This feature allow to force the users to change their password after account creation. This behavior is enabled by setting `credcheck.password_change_first_login` to `true`. For example:

```
CREATE USER user1 PASSWORD 'Rkd89,34' VALID UNTIL '2050-12-31';
```
Then connect to PostgreSQL using the new user:
```
$ psql -h localhost -d test -U user1
Password for user user1: 
psql (17.5 (Ubuntu 17.5-1.pgdg24.04+1))
SSL connection (protocol: TLSv1.3, cipher: TLS_AES_256_GCM_SHA384, compression: off, ALPN: postgresql)
Type "help" for help.

test=> SELECT count(1) FROM pg_stat_activity;
ERROR:  you must change your password first.
test=> ALTER USER user1 PASSWORD 'Zkd89,34';
ALTER ROLE
test=> 
test=> SELECT count(1) FROM pg_stat_activity;
 count 
-------
     6
(1 row)
```
The new password must be different from the current one. Use the
[password reuse policy](#password-reuse-policy) to also reject older passwords.

You can also force any user to change his password at any time using:
```
ALTER USER user1 SET credcheck_internal.force_change_password = true;
```

### [Prohibit password changes](#disallow-password-change)

This feature disallow users to change their password. This behavior is enabled by setting `credcheck.disallow_change_password` to `true`. For example:

```
$ psql -h localhost -d test -U user1
psql (17.5 (Ubuntu 17.5-1.pgdg24.04+1))
SSL connection (protocol: TLSv1.3, cipher: TLS_AES_256_GCM_SHA384, compression: off, ALPN: postgresql)
Type "help" for help.

test=> ALTER ROLE 'user1' PASSWORD 'My-New-Pass#123';
ERROR:  you are not allowed to change your password.
```

Even superusers can not change password when `credcheck.disallow_change_password` is enabled, to be able to change a password the superuser must execute `SET credcheck.superuser_nocheck = on;` before in the session.

### [Warning before password expire](#warning-before-password-expire)

To send a warning to the user N days before his password expires you can set the number of days
before using the `credcheck.password_valid_warning` setting. This feature is only available with
PostgreSQL v17 and above as it uses on login event trigger that is not available before.

The message will be: `WARNING: your password will expire in 7 days, please renew your password!`

To enable this feature you must execute the following DDL in all databases as postgres supersuser. To create it automatically on new databases, apply this DDL to the template0 database.
```
-- Add event trigger for valid until warning
CREATE OR REPLACE FUNCTION warning_valid_until()
  RETURNS event_trigger AS
$$
DECLARE
   warn_days integer;
BEGIN
        SELECT ((extract(epoch from valuntil) - extract(epoch from current_timestamp))/86400)::integer
                INTO warn_days
                FROM pg_catalog.pg_shadow WHERE usename = SESSION_USER ;
        
        IF ( warn_days <= current_setting('credcheck.password_valid_warning', true)::integer ) THEN
                RAISE WARNING 'Your password will expire in % days, please renew your password!', warn_days;
        END IF;
END;
$$
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
;

-- trigger definition
CREATE EVENT TRIGGER valid_until_warning
  ON login 
  EXECUTE FUNCTION warning_valid_until();
ALTER EVENT TRIGGER valid_until_warning ENABLE ALWAYS;
```
This DDL is also provided in the separated file `event_trigger.sql`.

The `SET search_path` clause is mandatory: the function is executed with the
privileges of the superuser that created it at each connection, without it a
user able to create a function in any schema can become superuser. If you have
installed a previous version of this function without this clause, execute
`event_trigger.sql` again in all databases, template databases included, or:
```
ALTER FUNCTION warning_valid_until() SET search_path = pg_catalog, pg_temp;
```

### [Password masking in logs](#password-masking-in-logs)

When `credcheck.no_password_logging` is enabled (the default), credcheck masks
passwords in the messages sent to the server log (statements logged by
`log_statement` or `log_min_duration_statement`, the `STATEMENT:` line of an
error, error details and context) and in the `query` column of `pg_lastlog`
(the latter always, whatever the value of `credcheck.no_password_logging`).
Each character of the secret is replaced by a dot, for example:

```
LOG:  statement: CREATE ROLE alice LOGIN PASSWORD '............';
```

The text is scanned as SQL, so comments, quoted identifiers and ordinary data
are not affected, and the following are masked:

- the value of a `PASSWORD` clause written as a string literal (`'...'`,
  `E'...'`) or a dollar-quoted string (`$tag$...$tag$`), which also covers
  FDW options such as `OPTIONS (password '...')` or `sslpassword`. The erroneous form
  `PASSWORD = '...'`, rejected by PostgreSQL but logged, is masked too;
- the same clauses inside the body of a `DO` block, a routine body or any other
  string literal or dollar-quoted string that contains the word `password`;
- every literal argument of `pg_check_password()`, and named arguments called
  `password` (`password => '...'`);
- the bind parameters logged for a statement that calls `pg_check_password()`.

The text of the utility statements is also masked for the extensions that keep
it, like `pg_stat_statements`. With `pg_stat_statements.track = 'all'` this only
works for the statements executed by a function or a `DO` block when credcheck is
loaded last: `shared_preload_libraries = 'pg_stat_statements,credcheck'`.

Masking can only work on the text of the statement. It can not detect a
password that is not written as the value of one of these constructs, for
example:

- a password given to a misspelled option (`PASSWORG '...'`), which is
  rejected and logged as is;
- a password passed to a user-defined function that wraps `pg_check_password()`
  or that executes `ALTER ROLE`;
- a password stored in a variable and used later, for example in a `DO` block
  that builds the `CREATE ROLE` command with `format()`;
- a password in a connection string, such as `dblink_connect('... password=...')`.

The only way to never have a clear text password in a statement is to send it
already encrypted, as psql's `\password` command does. Note that credcheck
rejects an encrypted password unless `credcheck.encrypted_password_allowed` is
enabled, and can not apply the password checks to it.

### [Limitations](#limitations)

This extension only works for the plain text passwords.

Example
```
postgres=# CREATE USER user1 PASSWORD 'this is some plain text';
CREATE ROLE
```
An error will report, if any user trying to create user with an ENCRYPTED password.

Example
```   
postgres=# CREATE USER user1 PASSWORD 'md55e4cc86d2d6a8b73bbefc4d5b91baa45';
ERROR:  password type is not a plain text
```

To allow the use of encrypted password in CREATE or ALTER ROLE, enable configuration custom
variable `credcheck.encrypted_password_allowed`.

This also affect the `\password` psql command as it sends encrypted passord to the backend.
 
Username checks will not get enforced while create an user without password, and while renaming the user if the user doesn't have a password defined.

Example (username checks won't invoke here)
```
postgres=# CREATE USER user1;
```

Example (username checks won't invoke here)
```
postgres=# ALTER USER user1 RENAME to test_user;
```

Example (username checks will invoke here and on the rename statement too)
```
postgres=# CREATE USER user1 PASSWORD 'this is some plain text';
CREATE ROLE
postgres=# ALTER USER user1 RENAME to test_user;
```

### [Authors](#authors)

- Dinesh Kumar
- Gilles Darold

Maintainer: Gilles Darold

### [License](#license)

This extension is free software distributed under the PostgreSQL License.

    Copyright (c) 2021-2023 MigOps Inc.
    Copyright (c) 2023 Gilles Darold
    Copyright (c) 2024-2026 HexaCluster Corp

### [Credits](#credits)

- Thanks to the [passwordcheck](https://www.postgresql.org/docs/current/passwordcheck.html) extension author
- Thanks to the [password policy](https://github.com/eendroroy/passwordpolicy) extension author
- Thanks to the [blog author](https://paquier.xyz/postgresql-2/postgres-module-highlight-customize-passwordcheck-to-secure-your-database/) Mickael Paquier
