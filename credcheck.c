/*-------------------------------------------------------------------------
 *
 * credcheck.c:
 * 		This file has the general PostgreSQL credential checks.
 *
 * This program is open source, licensed under the PostgreSQL license.
 * For license terms, see the LICENSE file.
 *
 * Copyright (c) 2021-2023: MigOps Inc
 * Copyright (c) 2023: Gilles Darold
 * Copyright (c) 2024-2026: HexaCluster Corp
 *
 *-------------------------------------------------------------------------
 */
#include <ctype.h>
#include <limits.h>
#include <unistd.h>

#ifdef USE_CRACKLIB
#include <crack.h>
#endif

#include "postgres.h"
#include "funcapi.h"
#include "miscadmin.h"

#include "access/genam.h"
#include "access/heapam.h"
#include "access/htup_details.h"
#include "access/parallel.h"
#if PG_VERSION_NUM >= 150000
#include "access/xlog.h"
#include "access/xlog_internal.h"
#include "access/xloginsert.h"
#include "access/xlogreader.h"
#endif

#if PG_VERSION_NUM >= 190000
#include "port.h"
#endif
#include "catalog/catalog.h"
#include "catalog/indexing.h"
#include "catalog/objectaccess.h"
#include "catalog/pg_auth_members.h"
#include "catalog/pg_authid.h"
#include "catalog/pg_db_role_setting.h"
#include "commands/extension.h"
#include "commands/user.h"
#include "common/int.h"
#if PG_VERSION_NUM >= 140000
#include "common/hmac.h"
#include "common/hashfn.h"
#else
#include "access/hash.h"
#endif

/*
 * Compatibility with older PostgreSQL versions: pg_write_barrier() only
 * exists since PostgreSQL 14, and palloc_extended()/MemoryContextAllocExtended()
 * with MCXT_ALLOC_NO_OOM too. Without these fallbacks the
 * library does not load (undefined symbol) or does not compile on PG 12/13.
 */
#if PG_VERSION_NUM < 140000 && !defined(MCXT_ALLOC_NO_OOM)
#define MCXT_ALLOC_NO_OOM 0
#define palloc_extended(size, flags) palloc(size)
#define MemoryContextAllocExtended(cxt, size, flags) MemoryContextAlloc(cxt, size)
#endif
#ifndef pg_write_barrier
#define pg_write_barrier() pg_compiler_barrier()
#endif
#include "common/sha2.h"
#include "executor/spi.h"
#include "libpq/auth.h"
#include "libpq/crypt.h"
#include "miscadmin.h"
#include "nodes/makefuncs.h"
#include "nodes/nodes.h"
#include "nodes/pg_list.h"
#include "parser/parser.h"
#if PG_VERSION_NUM < 150000
#include "postmaster/autovacuum.h"
#endif
#include "postmaster/postmaster.h"
#include "postmaster/bgworker.h"
#include "replication/walsender.h"
#include "pgtime.h"
#include "storage/latch.h"
#include "storage/proc.h"
#include "storage/procarray.h"
#include "tcop/utility.h"
#include "tcop/tcopprot.h"	/* debug_query_string */

#ifndef WIN32
#include <sys/mman.h>
#endif
#if PG_VERSION_NUM >= 190000
#include "storage/fd.h"
#endif
#include "storage/ipc.h"
#include "storage/lwlock.h"
#include "storage/lmgr.h"
#include "access/xact.h"
#include "storage/shmem.h"
#if PG_VERSION_NUM >= 140000
#include "utils/wait_event.h"
#else
#include "pgstat.h"
#endif
#include "libpq/pqsignal.h"
#include "utils/acl.h"
#include "utils/builtins.h"
#include "utils/formatting.h"
#include "catalog/pg_collation.h"
#include "mb/pg_wchar.h"
#include "utils/datetime.h"
#include "utils/fmgroids.h"
#include "utils/guc.h"
#include "utils/rel.h"
#include "utils/syscache.h"
#include "utils/timestamp.h"
#if PG_VERSION_NUM >= 190000
#include "utils/tuplestore.h"
#endif
#include "utils/varlena.h"

#define NOT_IN_PARALLEL_WORKER (ParallelWorkerNumber < 0)

/*
 * Statements executed on behalf of a user: client connections, and background
 * workers that run the SQL of a user (pg_cron, pg_dbms_job, ...).
 */
#if PG_VERSION_NUM >= 130000
#define IN_BACKGROUND_WORKER	(MyBackendType == B_BG_WORKER)
#else
#define IN_BACKGROUND_WORKER	(IsBackgroundWorker)
#endif
#define IN_USER_SESSION \
	((MyProcPort != NULL || IN_BACKGROUND_WORKER) && NOT_IN_PARALLEL_WORKER)

#if PG_VERSION_NUM < 160000
/*
 * guc_malloc() is only exported by utils/guc.h since PostgreSQL 16. On older
 * releases the "extra" data returned by a GUC check hook must be allocated
 * with malloc() because guc.c releases it with free(). Provide a local
 * equivalent with the same semantic (report at elevel and return NULL on
 * out of memory).
 */
static void *
guc_malloc(int elevel, size_t size)
{
	void	   *data;

	/* Avoid unportable behavior of malloc(0) */
	if (size == 0)
		size = 1;
	data = malloc(size);
	if (data == NULL)
		ereport(elevel,
				(errcode(ERRCODE_OUT_OF_MEMORY),
				 errmsg("out of memory")));
	return data;
}
#endif

/* Default passord encryption */
#define Password_encryption = PASSWORD_TYPE_SCRAM_SHA_256;
/* Name of external file to store password history in the PGDATA */
#define PGPH_DUMP_FILE_OLD  "global/pg_password_history"
#define PGPH_DUMP_FILE  "pg_password_history"

/* Number of output arguments (columns) in the pg_password_history pseudo table */
#define PG_PASSWORD_HISTORY_COLS	3
/* Number of output arguments (columns) in the pg_banned_role pseudo table */
#define PG_BANNED_ROLE_COLS		3

/* Magic number identifying the stats file format */
static const uint32 PGPH_FILE_HEADER = 0x48504750;
/* credcheck password history version, changes in which invalidate all entries */
static const uint32 PGPH_VERSION = 100;

/*
 * New (6.0) memory-mapped password history store. The dynahash is replaced by
 * an integer-indexed, separately-chained hash table living entirely inside a
 * mmap(MAP_SHARED) file (option C). No pointer is ever stored in the mapping:
 * buckets and chains reference slots by index. The legacy 5.x dump file (magic
 * PGPH_FILE_HEADER) is migrated into this store at startup.
 */
#define PGPH_MMAP_MAGIC     0x50484D50      /* "PHMP" */
#define PGPH_MMAP_VERSION   200
#define PGPH_TRANCHE_NAME                  "credcheck_history"
#define PGAF_TRANCHE_NAME                  "credcheck_auth_failure"

/*
 * ---------------------------------------------------------------------------
 * lastlog: utmp/wtmp-like login history persisted in a memory-mapped file.
 *
 * The runtime data lives in two areas:
 *   - an anonymous shared memory control struct (LastlogShared) holding the
 *     LWLock and the live (still connected) sessions array.  This is volatile
 *     and never persisted.
 *   - a memory-mapped, fixed-size ring of LastlogEntry records (the history
 *     plus boot/shutdown/crash markers).  This *is* the file, the kernel
 *     handles write-back; we only msync() periodically and at shutdown.
 *
 * Because the mapping base address differs between processes (EXEC_BACKEND,
 * ASLR), NOTHING in the mapped region may store a pointer: records are
 * addressed by integer index only.
 * ---------------------------------------------------------------------------
 */
#define LASTLOG_DUMP_FILE       "credcheck.lastlog"
#define LASTLOG_TRANCHE_NAME    "credcheck_lastlog"
static const uint32 LASTLOG_FILE_HEADER = 0x4C4C4743;   /* "LLGC" */
static const uint32 LASTLOG_VERSION = 100;
#define LASTLOG_HOST_LEN         64

typedef enum LastlogType
{
	LL_USER = 0,	/* a user session */
	LL_BOOT,	    /* PostgreSQL (re)start */
	LL_SHUTDOWN,	/* clean shutdown */
	LL_CRASH	    /* unclean previous shutdown detected at next boot */
} LastlogType;

/*
 * A single fixed-size record.  The query text is stored inline right after
 * the struct, capped at lastlog_query_size bytes; the real on-disk/in-mmap
 * stride is ll_record_stride (computed at startup and stored in the header),
 * so last_query must remain the final member.
 */
typedef struct LastlogEntry
{
	uint64	seqno;		      /* monotonic; 0 == empty slot */
	bool	 complete;		   /* written last, torn-write guard */
	LastlogType  type;
	char	 username[NAMEDATALEN];
	int	  pid;
	char	 remote_host[LASTLOG_HOST_LEN];   /* IP or "[local]" */
	int	  remote_port;
	TimestampTz  login_time;
	TimestampTz  logout_time;		/* 0 while still connected */
	bool	 active;		     /* still connected */
	char	 last_query[FLEXIBLE_ARRAY_MEMBER]; /* size lastlog_query_size */
} LastlogEntry;

#define LASTLOG_BASE_SIZE   (offsetof(LastlogEntry, last_query))

/* On-disk/in-mmap header, kept at offset 0 of the mapping. */
typedef struct LastlogFileHeader
{
	uint32	magic;
	uint32	version;
	uint32	record_stride;   /* bytes per record incl. inline query */
	uint32	capacity;	/* number of record slots (= lastlog_max) */
	uint32	head;	    /* index of next slot to (over)write */
	uint32	nused;	   /* number of valid records (<= capacity) */
	uint64	seqno;	   /* last allocated sequence number */
	bool	 clean_shutdown;  /* set true only on clean shutdown */
} LastlogFileHeader;

/*
 * Live session slot, one per backend, addressed by MyProc->pgprocno.
 * Lives in anonymous shared memory, never persisted.
 */
typedef struct LastlogActive
{
	bool	 in_use;
	int	  pid;
	char	 username[NAMEDATALEN];
	char	 remote_host[LASTLOG_HOST_LEN];
	int	  remote_port;
	TimestampTz  login_time;
	char	*last_query;      /* points inside LastlogShared->query_area */
} LastlogActive;

/* Anonymous shared control structure for lastlog. */
typedef struct LastlogShared
{
	LWLock      *lock;	    /* protects the mmap ring and active[] */
	int	  nactive_slots;   /* == MaxBackends */
	LastlogActive active[FLEXIBLE_ARRAY_MEMBER];
	/* query_area (nactive_slots * lastlog_query_size bytes) follows */
} LastlogShared;

#if PG_VERSION_NUM >= 150000
/*
 * Custom WAL resource manager used to keep the password history file in
 * sync between the primary and its standbys.
 *
 * RM_CREDCHECK_ID (150) is a stable custom WAL resource manager ID
 * allocated to credcheck; see the PostgreSQL custom WAL Rmgr registry at
 * https://wiki.postgresql.org/wiki/CustomWALResourceManagers.
 */
#define RM_CREDCHECK_ID			150
#define CREDCHECK_RMGR_NAME		"credcheck"

#define XLOG_CREDCHECK_PWD_ADD			0x10
#define XLOG_CREDCHECK_PWD_REMOVE		0x20
#define XLOG_CREDCHECK_PWD_REMOVE_USER	0x30
#define XLOG_CREDCHECK_PWD_RENAME		0x40
#define XLOG_CREDCHECK_PWD_RESET		0x50
#define XLOG_CREDCHECK_PWD_TIMESTAMP	0x60

typedef struct xl_credcheck_pwd_add
{
	char		rolename[NAMEDATALEN];
	char		password_hash[PG_SHA256_DIGEST_STRING_LENGTH];
	TimestampTz	password_date;
} xl_credcheck_pwd_add;

typedef struct xl_credcheck_pwd_remove
{
	char		rolename[NAMEDATALEN];
	char		password_hash[PG_SHA256_DIGEST_STRING_LENGTH];
} xl_credcheck_pwd_remove;

typedef struct xl_credcheck_pwd_remove_user
{
	char		rolename[NAMEDATALEN];
} xl_credcheck_pwd_remove_user;

typedef struct xl_credcheck_pwd_rename
{
	char		oldname[NAMEDATALEN];
	char		newname[NAMEDATALEN];
} xl_credcheck_pwd_rename;

typedef struct xl_credcheck_pwd_reset
{
	bool		has_user;
	char		rolename[NAMEDATALEN];	/* valid iff has_user */
} xl_credcheck_pwd_reset;

typedef struct xl_credcheck_pwd_timestamp
{
	char		rolename[NAMEDATALEN];
	TimestampTz	new_timestamp;
} xl_credcheck_pwd_timestamp;

static void credcheck_rmgr_redo(XLogReaderState *record);
static void credcheck_rmgr_desc(StringInfo buf, XLogReaderState *record);
static const char *credcheck_rmgr_identify(uint8 info);

static RmgrData credcheck_rmgr = {
	.rm_name = CREDCHECK_RMGR_NAME,
	.rm_redo = credcheck_rmgr_redo,
	.rm_desc = credcheck_rmgr_desc,
	.rm_identify = credcheck_rmgr_identify,
};
#endif		/* PG_VERSION_NUM >= 150000 */

static bool no_password_logging    = true;

#if PG_VERSION_NUM < 120000
#define table_open(r,l)	 heap_open(r,l)
#define table_openrv(r,l)	heap_openrv(r,l)
#define table_close(r,l)	heap_close(r,l)
#endif

#if PG_VERSION_NUM < 100000
#error Minimum version of PostgreSQL required is 10
#endif

/* Define ProcessUtility hook proto/parameters following the PostgreSQL version */
#if PG_VERSION_NUM >= 140000
#define PEL_PROCESSUTILITY_PROTO PlannedStmt *pstmt, const char *queryString, \
					bool readOnlyTree, \
					ProcessUtilityContext context, ParamListInfo params, \
					QueryEnvironment *queryEnv, DestReceiver *dest, \
					QueryCompletion *qc
#define PEL_PROCESSUTILITY_ARGS pstmt, queryString, readOnlyTree, context, params, queryEnv, dest, qc
#else
#if PG_VERSION_NUM >= 130000
#define PEL_PROCESSUTILITY_PROTO PlannedStmt *pstmt, const char *queryString, \
					ProcessUtilityContext context, ParamListInfo params, \
					QueryEnvironment *queryEnv, DestReceiver *dest, \
					QueryCompletion *qc
#define PEL_PROCESSUTILITY_ARGS pstmt, queryString, context, params, queryEnv, dest, qc
#else
#define PEL_PROCESSUTILITY_PROTO PlannedStmt *pstmt, const char *queryString, \
					ProcessUtilityContext context, ParamListInfo params, \
					QueryEnvironment *queryEnv, DestReceiver *dest, \
					char *completionTag
#define PEL_PROCESSUTILITY_ARGS pstmt, queryString, context, params, queryEnv, dest, completionTag
#endif
#endif

PG_MODULE_MAGIC;

/* Hooks */
static check_password_hook_type prev_check_password_hook = NULL;
static ProcessUtility_hook_type prev_ProcessUtility = NULL;
static ExecutorStart_hook_type prev_ExecutorStart = NULL;
static object_access_hook_type prev_object_access_hook = NULL;
static shmem_startup_hook_type prev_shmem_startup_hook = NULL;
#if PG_VERSION_NUM >= 150000
static shmem_request_hook_type prev_shmem_request_hook = NULL;
#endif
/* Hold previous client authent hook */
static ClientAuthentication_hook_type prev_ClientAuthentication = NULL;
/* Hold previous logging hook */
static emit_log_hook_type prev_log_hook = NULL;


/* In memory storage of password history */
typedef struct pgphHashKey
{
	char rolename[NAMEDATALEN];
	char password_hash[PG_SHA256_DIGEST_STRING_LENGTH];
} pgphHashKey;

typedef struct pgphEntry
{
	pgphHashKey key;			/* hash key of entry - MUST BE FIRST */
	TimestampTz password_date;
} pgphEntry;

/* On-disk/in-mmap header for the password history store. */
typedef struct PgphMmapHeader
{
	uint32	magic;
	uint32	version;
	uint32	capacity;	/* number of slots (= pgph_max) */
	uint32	nbuckets;	/* number of hash buckets */
	int32	nused;	  /* slots in use */
	int32	freehead;	/* head of free-slot list, -1 if full */
} PgphMmapHeader;

/* One slot of the chained hash table; addressed by integer index only. */
typedef struct PgphSlot
{
	int32	next;	   /* next slot in bucket chain or free list */
	int32	used;	   /* 1 = occupied, 0 = free */
	pgphEntry    entry;	  /* {key, password_date} */
} PgphSlot;

/* Global shared state */
typedef struct pgphSharedState
{
	LWLock     *lock;		   /* protects hashtable search/modification */
	int	    num_entries;	    /* number of entries in the password history */
} pgphSharedState;


/* Links to shared memory state */
static pgphSharedState *pgph = NULL;
static HTAB *pgph_hash = NULL;

/* pgph memory-mapped store (process-local pointers into the mapping) */
static char	     *pgph_base = NULL;
static PgphMmapHeader    *pgph_hdr = NULL;
static int32	     *pgph_buckets = NULL;
static PgphSlot	  *pgph_slots = NULL;
static Size		pgph_mmap_size = 0;
static int pgph_max = 65535;
static int pgaf_max = 1024;

/* lastlog runtime state (process-local where noted) */
static LastlogShared *lastlog = NULL;	    /* anon shmem control */
static char	  *ll_mmap_base = NULL;	/* process-local mmap base */
static LastlogFileHeader *ll_hdr = NULL;	 /* == (header *) ll_mmap_base */
static Size	   ll_mmap_size = 0;	  /* process-local mapped size */
static uint32	 ll_record_stride = 0;      /* bytes per record */
static int	    ll_my_slot = -1;	   /* this backend's active idx */

/* lastlog GUCs */
static bool lastlog_enabled = false;
static int  lastlog_max = 1024;
static bool lastlog_track_query = false;
static int  lastlog_query_size = 1024;
static int  lastlog_flush_interval = 0;	  /* seconds; 0 = shutdown only */
static int fail_max = 0;
static bool reset_superuser = false;
static bool encrypted_password_allowed = false;

/* In memory storage of auth failure history */
typedef struct pgafHashKey
{
	Oid  roleid;
} pgafHashKey;

typedef struct pgafEntry
{
	pgafHashKey key;			/* hash key of entry - MUST BE FIRST */
	float failure_count;
	TimestampTz banned_date;
	TimestampTz last_failure;	/* used to evict an entry when the cache is full */
} pgafEntry;

/* Global shared state */
typedef struct pgafSharedState
{
	LWLock     *lock;		   /* protects hashtable search/modification */
	int	    num_entries;	    /* number of entries in the auth failure history */
} pgafSharedState;

static pgafSharedState *pgaf = NULL;
static HTAB *pgaf_hash = NULL;


/* Functions */
extern void _PG_init(void);
extern void _PG_fini(void);
static void cc_ProcessUtility(PEL_PROCESSUTILITY_PROTO);
static void cc_ExecutorStart(QueryDesc *queryDesc, int eflags);
static void cc_object_access(ObjectAccessType access, Oid classId, Oid objectId,
							 int subId, void *arg);

static void flush_password_history(void);
static pgphEntry *pgph_entry_alloc(pgphHashKey *key, TimestampTz password_date);

/* pgph memory-mapped table API */
static void pgph_mmap_attach(void);
static void pgph_tab_init(void);
static pgphEntry *pgph_tab_find(pgphHashKey *key);
static pgphEntry *pgph_tab_enter(pgphHashKey *key, bool *found);
static void pgph_tab_remove(pgphHashKey *key);
static void pgph_tab_rekey(pgphEntry *entry, pgphHashKey *newkey);
static void pgph_msync(int flags);
static pgphEntry *pgph_slurp_legacy(int32 *n_out);
static pgphEntry *pgph_slurp_resized(int32 *n_out);
static pgafEntry *pgaf_entry_alloc(pgafHashKey *key, float failure_count);
#if PG_VERSION_NUM >= 150000
static void pghist_shmem_request(void);
#endif
static void pghist_shmem_startup(void);
static void pgph_shmem_startup(void);
static void pgaf_shmem_startup(void);

/* lastlog forward declarations */
static Size lastlog_memsize(void);
static void lastlog_shmem_startup(void);
static void lastlog_mmap_attach(void);
static void lastlog_init_header(void);
static void lastlog_append_marker(LastlogType type);
static void lastlog_record_login(Port *port);
static void lastlog_finalize_session(int code, Datum arg);
static void lastlog_track_last_query(const char *query_string, int location, int len);
static bool query_has_password(const char *s);
static void mask_passwords(char *s);
/* nesting level of utility statements being executed (lastlog tracking) */
static int ll_utility_depth = 0;
static void lastlog_msync(int flags);
PGDLLEXPORT void lastlog_bgworker_main(Datum main_arg);
static void lastlog_bgworker_shutdown(int code, Datum arg);
extern PGDLLEXPORT Datum credcheck_lastlog(PG_FUNCTION_ARGS);
#if PG_VERSION_NUM >= 120000
static int  entry_cmp(const void *lhs, const void *rhs);
#endif
static Size pgph_memsize(void);
static void pg_password_history_internal(FunctionCallInfo fcinfo);
static void fix_log(ErrorData *edata);
static Size pgaf_memsize(void);
static void credcheck_max_auth_failure(Port *port, int status);
static float get_auth_failure(const char *username, Oid userid, int status);
static float save_auth_failure(Port *port, Oid userid);
static void remove_auth_failure(const char *username, Oid userid);
#if PG_VERSION_NUM >= 120000
static void pgaf_forget_role(Oid roleid);
#endif
static void pg_banned_role_internal(FunctionCallInfo fcinfo);
static void set_force_change_password(Oid databaseid, Oid roleid, char *valuestr);
static void fc_xact_callback(XactEvent event, void *arg);
static void fc_subxact_callback(SubXactEvent event, SubTransactionId mySubid,
								SubTransactionId parentSubid, void *arg);

/* Username flags*/
static int username_min_length = 1;
static int username_min_special = 0;
static int username_min_digit = 0;
static int username_min_upper = 0;
static int username_min_lower = 0;
static int username_min_repeat = 0;
static char *username_not_contain = NULL;
static char *username_contain = NULL;
static bool username_contain_password = true;
static bool username_ignore_case = false;
static char *username_whitelist = NULL;
static char *max_auth_whitelist = NULL;
/*
 * Roles listed in credcheck.whitelist_password_valid are exempted from the
 * VALID UNTIL policy (password_valid_until, password_valid_min and
 * password_valid_max) but are still subject to all other checks (issue #96).
 */
static char *password_valid_whitelist = NULL;

/*
 * Login time restrictions: credcheck.login_denied_hours,
 * credcheck.login_denied_days and credcheck.whitelist_login_time.
 * The raw strings are parsed once by the check hooks into the structures
 * below (GUC "extra" data), so nothing is parsed at login time.
 */
#define LT_MAX_RANGES	64
typedef struct LoginDeniedHours
{
	int		nranges;
	struct
	{
		int		start;		/* minutes since midnight, inclusive */
		int		end;		/* minutes since midnight, exclusive */
	}		ranges[FLEXIBLE_ARRAY_MEMBER];
} LoginDeniedHours;

static char *login_denied_hours = NULL;
static char *login_denied_days = NULL;
static char *login_time_whitelist = NULL;
static LoginDeniedHours *login_denied_hours_parsed = NULL;
static int	login_denied_days_mask = 0;	/* bit n set = tm_wday n denied, 0 = sunday */

/* Password flags*/
static int password_min_length = 1;
static int password_min_special = 0;
static int password_min_digit = 0;
static int password_min_upper = 0;
static int password_min_lower = 0;
static int password_min_repeat = 0;
static char *password_not_contain = NULL;
static char *password_contain = NULL;
static bool password_contain_username = true;
static bool password_ignore_case = false;
static int password_valid_until = 0;
static int password_valid_min = 0;
static int password_valid_warning = 0;
static int password_valid_max = 0;
static int auth_delay_milliseconds = 0;
static bool password_change_first_login = false;
static bool force_change_password = false;

/*
 * Nesting level of the transaction in which the session has done its forced
 * password change, 0 when there is none. The restriction is lifted when that
 * transaction commits, see fc_xact_callback().
 */
static int	fc_lift_nestlevel = 0;
static bool disallow_change_password = false;
static bool superuser_nocheck = false;
/* true while a statement exempted by superuser_nocheck is executed */
static bool nocheck_running = false;

#if PG_VERSION_NUM >= 120000
/*
 password_reuse_history:
	number of distinct passwords set before a password can be reused.
 password_reuse_interval:
	amount of time it takes before a password can be reused again.
*/
static int password_reuse_history = 0;
static int password_reuse_interval = 0;

char *str_to_sha256(const char *str, const char *salt);
#endif

bool check_whitelist(char **newval, void **extra, GucSource source);
bool is_in_whitelist(char *username, char *whitelist);
static bool check_login_denied_hours(char **newval, void **extra, GucSource source);
static void assign_login_denied_hours(const char *newval, void *extra);
static bool check_login_denied_days(char **newval, void **extra, GucSource source);
static void assign_login_denied_days(const char *newval, void *extra);
static void check_login_time(Port *port);

/*
 * Lower-case a string following the database collation, as lower() does, so
 * that multibyte characters are handled as characters (issue #91). Only the
 * first 'max' characters are kept.
 */
static char *to_nlower(const char *str, size_t max) {
  char *lower_str;

  lower_str = str_tolower(str, strlen(str), DEFAULT_COLLATION_OID);

  if (max < INT_MAX && (size_t) pg_mbstrlen(lower_str) > max)
    lower_str[pg_mbcharcliplen(lower_str, strlen(lower_str), (int) max)] = '\0';

  return lower_str;
}

static bool str_contains(const char *chars, const char *str) {
    char *chars_copy;
    char *token;
    char *saveptr = NULL;
    bool found = false;
    /* Make a copy of chars since strtok_r modifies the string */
    chars_copy = pstrdup(chars);

    token = strtok_r(chars_copy, ",", &saveptr);
    while (token != NULL) {
	if (strstr(str, token) != NULL) {
	    found = true;
	    break;
	}
	token = strtok_r(NULL, ",", &saveptr);
    }
    pfree(chars_copy);
    return found;
}

/*
 * Count the lower case, upper case, digit and other characters of a string in
 * the database encoding. A multibyte character is counted once (issue #91): it
 * is a lower or upper case letter when the case mapping of the database
 * collation changes it, as lower()/upper() do, otherwise a special character.
 */
static void check_str_counters(const char *str, int *lower, int *upper,
				int *digit, int *special) {
  int len;

  for (const char *i = str; *i; i += len) {
    len = pg_mblen(i);

    if (len == 1) {
      unsigned char c = (unsigned char) *i;

      if (islower(c)) {
        (*lower)++;
      } else if (isupper(c)) {
        (*upper)++;
      } else if (isdigit(c)) {
        (*digit)++;
      } else {
        (*special)++;
      }
    } else {
      char *lc = str_tolower(i, len, DEFAULT_COLLATION_OID);
      char *uc = str_toupper(i, len, DEFAULT_COLLATION_OID);
      bool is_lc = (strlen(lc) == (size_t) len && memcmp(lc, i, len) == 0);
      bool is_uc = (strlen(uc) == (size_t) len && memcmp(uc, i, len) == 0);

      if (is_lc && !is_uc) {
        (*lower)++;
      } else if (is_uc && !is_lc) {
        (*upper)++;
      } else {
        (*special)++;
      }
      pfree(lc);
      pfree(uc);
    }
  }
}

/*
 * Return true when a character is repeated consecutively more than max_repeat
 * times. Characters are compared as a whole, not byte per byte, so that
 * repeated multibyte characters are detected and a multibyte character made of
 * identical bytes is not seen as a repetition (issue #91).
 */
static bool char_repeat_exceeds(const char *str, int max_repeat) {
  const char *prev = NULL;
  int prevlen = 0;
  int occurred = 0;

  for (const char *p = str; *p; p += prevlen) {
    int len = pg_mblen(p);

    if (prev != NULL && len == prevlen && memcmp(prev, p, len) == 0) {
      occurred++;
      if (occurred > max_repeat)
        return true;
    } else {
      occurred = 1;
    }
    prev = p;
    prevlen = len;
  }
  return false;
}

static void
username_check(const char *username, const char *password)
{
	int user_total_special = 0;
	int user_total_digit = 0;
	int user_total_upper = 0;
	int user_total_lower = 0;

	char *tmp_pass = NULL;
	char *tmp_user = NULL;
	char *tmp_contains = NULL;
	char *tmp_not_contains = NULL;

	/* checks has to be done by ignoring case */
	if (username_ignore_case)
	{
		if (password != NULL && strlen(password) > 0)
			tmp_pass = to_nlower(password, INT_MAX);
		tmp_user = to_nlower(username, INT_MAX);
		tmp_contains = to_nlower(username_contain, INT_MAX);
		tmp_not_contains = to_nlower(username_not_contain, INT_MAX);
	}
	else
	{
		if (password != NULL && strlen(password) > 0)
			tmp_pass = pstrdup(password);
		tmp_user = pstrdup(username);
		tmp_contains = pstrdup(username_contain);
		tmp_not_contains = pstrdup(username_not_contain);
	}

	/* Rule 1: username length, in characters */
	if (pg_mbstrlen(tmp_user) < username_min_length)
	{
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
				errmsg(gettext_noop("username length should match the configured %s (%d)"), 
				     "credcheck.username_min_length", username_min_length)));
		goto clean;
	}

	/* Rule 2: username contains password
	 * Note:
	 * tmp_pass is NULL for ALTER USER ... RENAME TO ...;
	 * statement so this rule can not be applied.
	 */
	if (tmp_pass != NULL && username_contain_password)
	{
		if (strstr(tmp_user, tmp_pass)) {
			ereport(ERROR,
				(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
					errmsg(gettext_noop("username should not contain password"))));
			goto clean;
		}
	}

	/* Rule 3: contain characters */
	if (tmp_contains != NULL && strlen(tmp_contains) > 0)
	{
		if (str_contains(tmp_contains, tmp_user) == false)
		{
			ereport(ERROR,
				(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
					errmsg(gettext_noop("username does not contain the configured %s characters: %s"),
	 						"credcheck.username_contain", tmp_contains)));
			goto clean;
		}
	}

	/* Rule 4: not contain characters */
	if (tmp_not_contains != NULL && strlen(tmp_not_contains) > 0)
	{
		if (str_contains(tmp_not_contains, tmp_user) == true)
		{
			ereport(ERROR,
				(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
					errmsg(gettext_noop("username contains the configured %s unauthorized characters: %s"),
						"credcheck.username_not_contain", tmp_not_contains)));
			goto clean;
		}
	}

	check_str_counters(tmp_user, &user_total_lower, &user_total_upper,
		     &user_total_digit, &user_total_special);

	/* Rule 5: total upper characters */
	if (!username_ignore_case && user_total_upper < username_min_upper)
	{
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
				errmsg("username does not contain the configured %s characters (%d)",
				     "credcheck.username_min_upper", username_min_upper)));
		goto clean;
	}

	/* Rule 6: total lower characters */
	if (!username_ignore_case && user_total_lower < username_min_lower)
	{
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
				errmsg("username does not contain the configured %s characters (%d)",
				     "credcheck.username_min_lower", username_min_lower)));
		goto clean;
	}

	/* Rule 7: total digits */
	if (user_total_digit < username_min_digit)
	{
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
				errmsg("username does not contain the configured %s characters (%d)",
				     "credcheck.username_min_digit", username_min_digit)));
		goto clean;
	}

	/* Rule 8: total special */
	if (user_total_special < username_min_special)
	{
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
				errmsg("username does not contain the configured %s characters (%d)",
				     "credcheck.username_min_special", username_min_special)));
		goto clean;
	}

	/* Rule 9: minimum char repeat */
	if (username_min_repeat)
	{
		if (char_repeat_exceeds(tmp_user, username_min_repeat))
		{
			ereport(ERROR,
				(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
				   errmsg(gettext_noop("%s characters are repeated more than the "
						"configured %s times (%d)"), "username", "credcheck.username_min_repeat", username_min_repeat)));
			goto clean;
		}
	}
	clean:

	/* tmp_pass is NULL when no password was given; pfree(NULL) is not allowed */
	if (tmp_pass != NULL)
		pfree(tmp_pass);
	pfree(tmp_user);
	pfree(tmp_contains);
	pfree(tmp_not_contains);
}

/* We just check that the list is valid, no username existing check */
bool
check_whitelist(char **newval, void **extra, GucSource source)
{
	char	*rawstring;
	List	*elemlist;

	/* Need a modifiable copy of string */
	rawstring = pstrdup(*newval);
	/* Parse string into list of identifiers */
	if (!SplitIdentifierString(rawstring, ',', &elemlist))
	{
		/* syntax error in list */
		GUC_check_errdetail("List syntax is invalid.");
		pfree(rawstring);
		list_free(elemlist);
		return false;
	}

	pfree(rawstring);
	list_free(elemlist);

	return true;
}

/* check if the username is in the whitelist */
bool
is_in_whitelist(char *username, char *whitelist)
{
	char	*rawstring;
	List	*elemlist;
	ListCell   *l;
	int len =  0;

	Assert(username != NULL);
	Assert(whitelist != NULL);

	len =  strlen(whitelist);
	if (len == 0)
		return false;

	/* Need a modifiable copy of string */
	rawstring = palloc0(sizeof(char) * (len+1));
	strcpy(rawstring, whitelist);
	/* Parse string into list of identifiers */
	if (!SplitIdentifierString(rawstring, ',', &elemlist))
	{
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
				errmsg("username list is invalid: %s", whitelist)));
		list_free(elemlist);
		pfree(rawstring);
		return false;
	}

	foreach(l, elemlist)
	{
		char	*tok = (char *) lfirst(l);

		/*
		 * The username is in the list. SplitIdentifierString() has converted
		 * the names to lower case unless they are double quoted, like the SQL
		 * identifiers: "ALICE" is not the role alice (issue #119).
		 */
		if (strcmp(tok, username) == 0)
		{
			list_free(elemlist);
			pfree(rawstring);
			return true;
		}
	}

	list_free(elemlist);
	pfree(rawstring);

	return false;
}

/*
 * Parse one "HH:MM" token; "24:00" is only accepted when allow_24 is true.
 * Returns the number of minutes since midnight or -1 on error.
 */
static int
parse_hhmm(const char *str, bool allow_24)
{
	int		h, m, n = 0;

	if (strlen(str) != 5 || !isdigit((unsigned char) str[0]) ||
		!isdigit((unsigned char) str[1]) || str[2] != ':' ||
		!isdigit((unsigned char) str[3]) || !isdigit((unsigned char) str[4]))
		return -1;
	if (sscanf(str, "%2d:%2d%n", &h, &m, &n) != 2 || n != 5)
		return -1;
	if (m > 59)
		return -1;
	if (h == 24 && m == 0 && allow_24)
		return 24 * 60;
	if (h > 23)
		return -1;
	return h * 60 + m;
}

static bool
check_login_denied_hours(char **newval, void **extra, GucSource source)
{
	char	   *rawstring;
	List	   *elemlist;
	ListCell   *l;
	LoginDeniedHours *parsed;
	int			starts[LT_MAX_RANGES];
	int			ends[LT_MAX_RANGES];
	int			i = 0;

	rawstring = pstrdup(*newval);
	if (!SplitIdentifierString(rawstring, ',', &elemlist))
	{
		GUC_check_errdetail("List syntax is invalid.");
		pfree(rawstring);
		list_free(elemlist);
		return false;
	}
	if (list_length(elemlist) > LT_MAX_RANGES)
	{
		GUC_check_errdetail("At most %d time ranges are allowed.", LT_MAX_RANGES);
		pfree(rawstring);
		list_free(elemlist);
		return false;
	}

	foreach(l, elemlist)
	{
		char	   *tok = (char *) lfirst(l);
		char	   *dash = strchr(tok, '-');
		int			start, end;

		if (dash == NULL)
			start = end = -1;
		else
		{
			*dash = '\0';
			start = parse_hhmm(tok, false);
			end = parse_hhmm(dash + 1, true);
			*dash = '-';
		}
		if (start < 0 || end < 0)
		{
			GUC_check_errdetail("Invalid time range \"%s\", expected HH:MM-HH:MM.", tok);
			pfree(rawstring);
			list_free(elemlist);
			return false;
		}
		if (start == end)
		{
			GUC_check_errdetail("Time range \"%s\" is empty, use 00:00-24:00 for a whole day.", tok);
			pfree(rawstring);
			list_free(elemlist);
			return false;
		}
		starts[i] = start;
		ends[i] = end;
		i++;
	}
	pfree(rawstring);
	list_free(elemlist);

	/*
	 * Allocate the result only once the whole value is known to be valid:
	 * guc_malloc() memory must not be released with free() from PostgreSQL 16
	 * on (it lives in a GUC memory context), so never allocate before an
	 * error exit.
	 */
	parsed = (LoginDeniedHours *) guc_malloc(LOG,
						offsetof(LoginDeniedHours, ranges) +
						Max(i, 1) * sizeof(parsed->ranges[0]));
	if (parsed == NULL)
		return false;
	parsed->nranges = i;
	while (--i >= 0)
	{
		parsed->ranges[i].start = starts[i];
		parsed->ranges[i].end = ends[i];
	}
	*extra = (void *) parsed;
	return true;
}

static void
assign_login_denied_hours(const char *newval, void *extra)
{
	login_denied_hours_parsed = (LoginDeniedHours *) extra;
}

/* Return the tm_wday number (0 = sunday) of a day name, or -1 */
static int
parse_weekday(const char *str)
{
	static const char *const short_names[] = {"sun", "mon", "tue", "wed", "thu", "fri", "sat"};
	static const char *const long_names[] = {"sunday", "monday", "tuesday",
		"wednesday", "thursday", "friday", "saturday"};
	int		d;

	for (d = 0; d < 7; d++)
	{
		if (pg_strcasecmp(str, short_names[d]) == 0 ||
			pg_strcasecmp(str, long_names[d]) == 0)
			return d;
	}
	return -1;
}

static bool
check_login_denied_days(char **newval, void **extra, GucSource source)
{
	char	   *rawstring;
	List	   *elemlist;
	ListCell   *l;
	int			mask = 0;
	int		   *parsed;

	rawstring = pstrdup(*newval);
	if (!SplitIdentifierString(rawstring, ',', &elemlist))
	{
		GUC_check_errdetail("List syntax is invalid.");
		pfree(rawstring);
		list_free(elemlist);
		return false;
	}

	foreach(l, elemlist)
	{
		char	   *tok = (char *) lfirst(l);
		char	   *dash = strchr(tok, '-');
		int			first, last;

		if (dash != NULL)
		{
			*dash = '\0';
			first = parse_weekday(tok);
			last = parse_weekday(dash + 1);
			*dash = '-';
		}
		else
			first = last = parse_weekday(tok);

		if (first < 0 || last < 0)
		{
			GUC_check_errdetail("Invalid week day \"%s\", expected mon, tue, wed, thu, fri, sat, sun or a range like mon-fri.", tok);
			pfree(rawstring);
			list_free(elemlist);
			return false;
		}
		/* a range can wrap around the end of the week, e.g. fri-mon */
		for (;;)
		{
			mask |= (1 << first);
			if (first == last)
				break;
			first = (first + 1) % 7;
		}
	}
	pfree(rawstring);
	list_free(elemlist);

	parsed = (int *) guc_malloc(LOG, sizeof(int));
	if (parsed == NULL)
		return false;
	*parsed = mask;
	*extra = (void *) parsed;
	return true;
}

static void
assign_login_denied_days(const char *newval, void *extra)
{
	login_denied_days_mask = extra ? *((int *) extra) : 0;
}

/*
 * Reject the connection with a FATAL error if the current day or time is
 * denied by credcheck.login_denied_days or credcheck.login_denied_hours.
 * Replication connections (physical and logical walsenders) are never
 * refused, and roles listed in credcheck.whitelist_login_time are exempted.
 * The current time is evaluated in the server timezone (the timezone set in
 * the configuration); client-supplied settings are not applied yet when the
 * authentication hook is called.
 */
static void
check_login_time(Port *port)
{
	pg_time_t	now;
	struct pg_tm *tm;
	int			minutes;
	int			i;
	static const char *const day_names[] = {"sun", "mon", "tue", "wed", "thu", "fri", "sat"};

	if (login_denied_days_mask == 0 &&
		(login_denied_hours_parsed == NULL || login_denied_hours_parsed->nranges == 0))
		return;

	/* never block replication */
	if (am_walsender)
		return;

	if (port->user_name == NULL ||
		is_in_whitelist(port->user_name, login_time_whitelist))
		return;

	now = timestamptz_to_time_t(GetCurrentTimestamp());
	tm = pg_localtime(&now, session_timezone);
	if (tm == NULL)
		return;
	minutes = tm->tm_hour * 60 + tm->tm_min;

	if (login_denied_days_mask & (1 << tm->tm_wday))
		ereport(FATAL,
				(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
				 errmsg("rejecting connection, user '%s' is not allowed to connect at this time",
						port->user_name),
				 errdetail_log("Logins are denied on %s by credcheck.login_denied_days.",
							   day_names[tm->tm_wday])));

	if (login_denied_hours_parsed == NULL)
		return;

	for (i = 0; i < login_denied_hours_parsed->nranges; i++)
	{
		int		start = login_denied_hours_parsed->ranges[i].start;
		int		end = login_denied_hours_parsed->ranges[i].end;
		bool	denied;

		if (start < end)
			denied = (minutes >= start && minutes < end);
		else					/* range crossing midnight */
			denied = (minutes >= start || minutes < end);

		if (denied)
			ereport(FATAL,
					(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
					 errmsg("rejecting connection, user '%s' is not allowed to connect at this time",
							port->user_name),
					 errdetail_log("Logins are denied from %02d:%02d to %02d:%02d by credcheck.login_denied_hours, server time is %02d:%02d.",
								   start / 60, start % 60, end / 60, end % 60,
								   tm->tm_hour, tm->tm_min)));
	}
}


static void password_check(const char *username, const char *password)
{

	int pass_total_special = 0;
	int pass_total_digit = 0;
	int pass_total_upper = 0;
	int pass_total_lower = 0;

	char *tmp_pass = NULL;
	char *tmp_user = NULL;
	char *tmp_contains = NULL;
	char *tmp_not_contains = NULL;

	Assert(username != NULL);
	Assert(password != NULL);

	/* checks has to be done by ignoring case */
	if (password_ignore_case)
	{
		tmp_pass = to_nlower(password, INT_MAX);
		tmp_user = to_nlower(username, INT_MAX);
		tmp_contains = to_nlower(password_contain, INT_MAX);
		tmp_not_contains = to_nlower(password_not_contain, INT_MAX);
	}
	else
	{
		tmp_pass = pstrdup(password);
		tmp_user = pstrdup(username);
		tmp_contains = pstrdup(password_contain);
		tmp_not_contains = pstrdup(password_not_contain);
	}

	/* Rule 1: password length, in characters */
	if (pg_mbstrlen(tmp_pass) < password_min_length)
	{
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
				errmsg(gettext_noop("password length should match the configured %s (%d)"),
				     "credcheck.password_min_length", password_min_length)));
		goto clean;
	}

	/* Rule 2: password contains username */
	if (password_contain_username)
	{
		if (strstr(tmp_pass, tmp_user))
		{
			ereport(ERROR,
				(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
					errmsg(gettext_noop("password should not contain username"))));
			goto clean;
		}
	}

	/* Rule 3: contain characters */
	if (tmp_contains != NULL && strlen(tmp_contains) > 0)
	{
		if (str_contains(tmp_contains, tmp_pass) == false)
		{
			ereport(ERROR,
				(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
					errmsg(gettext_noop("password does not contain the configured %s characters: %s"), 
						"credcheck.password_contain", tmp_contains)));
			goto clean;
		}
	}

	/* Rule 4: not contain characters */
	if (tmp_not_contains != NULL && strlen(tmp_not_contains) > 0)
	{
		if (str_contains(tmp_not_contains, tmp_pass) == true)
		{
			ereport(ERROR,
				(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
					errmsg(gettext_noop("password contains the configured %s unauthorized characters: %s"),
						"credcheck.password_not_contain", tmp_not_contains)));
			goto clean;
		}
	}

	check_str_counters(tmp_pass, &pass_total_lower, &pass_total_upper,
		     &pass_total_digit, &pass_total_special);

	/* Rule 5: total upper characters */
	if (!password_ignore_case && pass_total_upper < password_min_upper)
	{
		ereport(ERROR,
			(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
				errmsg("password does not contain the configured %s characters (%d)",
				     "credcheck.password_min_upper", password_min_upper)));
		goto clean;
	}

	/* Rule 6: total lower characters */
	if (!password_ignore_case && pass_total_lower < password_min_lower)
	{
		ereport(ERROR,
			(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
				errmsg("password does not contain the configured %s characters (%d)",
				     "credcheck.password_min_lower", password_min_lower)));
		goto clean;
	}

	/* Rule 7: total digits */
	if (pass_total_digit < password_min_digit)
	{
		ereport(ERROR,
			(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
				errmsg("password does not contain the configured %s characters (%d)",
				     "credcheck.password_min_digit", password_min_digit)));
		goto clean;
	}

	/* Rule 8: total special */
	if (pass_total_special < password_min_special)
	{
		ereport(ERROR,
			(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
				errmsg("password does not contain the configured %s characters (%d)",
				     "credcheck.password_min_special", password_min_special)));
		goto clean;
	}

	/* Rule 9: minimum char repeat */
	if (password_min_repeat)
	{
		if (char_repeat_exceeds(tmp_pass, password_min_repeat))
		{
			ereport(ERROR,
				(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
				   errmsg("%s characters are repeated more than the "
						"configured %s times (%d)", "password",
						"credcheck.password_min_repeat", password_min_repeat)));
			goto clean;
		}
	}

	clean:

	pfree(tmp_pass);
	pfree(tmp_user);
	pfree(tmp_contains);
	pfree(tmp_not_contains);
}

static void
username_guc(void)
{
	DefineCustomIntVariable("credcheck.username_min_length",
				gettext_noop("minimum username length"), NULL,
				&username_min_length, 1, 1, INT_MAX, PGC_SUSET, 0,
				NULL, NULL, NULL);

	DefineCustomIntVariable("credcheck.username_min_special",
				gettext_noop("minimum username special characters"),
				NULL, &username_min_special, 0, 0, INT_MAX,
				PGC_SUSET, 0, NULL, NULL, NULL);

	DefineCustomIntVariable("credcheck.username_min_digit",
				gettext_noop("minimum username digits"), NULL,
				&username_min_digit, 0, 0, INT_MAX, PGC_SUSET, 0,
				NULL, NULL, NULL);

	DefineCustomIntVariable("credcheck.username_min_upper",
				gettext_noop("minimum username uppercase letters"),
				NULL, &username_min_upper, 0, 0, INT_MAX, PGC_SUSET,
				0, NULL, NULL, NULL);

	DefineCustomIntVariable("credcheck.username_min_lower",
				gettext_noop("minimum username lowercase letters"),
				NULL, &username_min_lower, 0, 0, INT_MAX, PGC_SUSET,
				0, NULL, NULL, NULL);

	DefineCustomIntVariable("credcheck.username_min_repeat",
				gettext_noop("minimum username characters repeat"),
				NULL, &username_min_repeat, 0, 0, INT_MAX,
				PGC_SUSET, 0, NULL, NULL, NULL);

	DefineCustomBoolVariable("credcheck.username_contain_password",
				gettext_noop("username contains password"), NULL,
				&username_contain_password, true, PGC_SUSET, 0,
				NULL, NULL, NULL);

	DefineCustomBoolVariable("credcheck.username_ignore_case",
				gettext_noop("ignore case while username checking"),
				NULL, &username_ignore_case, false, PGC_SUSET, 0,
				NULL, NULL, NULL);

	DefineCustomStringVariable(
				"credcheck.username_not_contain",
				gettext_noop("username should not contain these characters"), NULL,
				&username_not_contain, "", PGC_SUSET, 0, NULL, NULL, NULL);

	DefineCustomStringVariable(
				"credcheck.username_contain",
				gettext_noop("password should contain these characters"), NULL,
				&username_contain, "", PGC_SUSET, 0, NULL, NULL, NULL);
}

static void
password_guc(void)
{
	DefineCustomIntVariable("credcheck.password_min_length",
				gettext_noop("minimum password length"), NULL,
				&password_min_length, 1, 1, INT_MAX, PGC_SUSET, 0,
				NULL, NULL, NULL);

	DefineCustomIntVariable("credcheck.password_min_special",
				gettext_noop("minimum special characters"), NULL,
				&password_min_special, 0, 0, INT_MAX, PGC_SUSET, 0,
				NULL, NULL, NULL);

	DefineCustomIntVariable("credcheck.password_min_digit",
				gettext_noop("minimum password digits"), NULL,
				&password_min_digit, 0, 0, INT_MAX, PGC_SUSET, 0,
				NULL, NULL, NULL);

	DefineCustomIntVariable("credcheck.password_min_upper",
				gettext_noop("minimum password uppercase letters"),
				NULL, &password_min_upper, 0, 0, INT_MAX, PGC_SUSET,
				0, NULL, NULL, NULL);

	DefineCustomIntVariable("credcheck.password_min_lower",
				gettext_noop("minimum password lowercase letters"),
				NULL, &password_min_lower, 0, 0, INT_MAX, PGC_SUSET,
				0, NULL, NULL, NULL);

	DefineCustomIntVariable("credcheck.password_min_repeat",
				gettext_noop("minimum password characters repeat"),
				NULL, &password_min_repeat, 0, 0, INT_MAX,
				PGC_SUSET, 0, NULL, NULL, NULL);

	DefineCustomBoolVariable("credcheck.password_contain_username",
				gettext_noop("password contains username"), NULL,
				&password_contain_username, true, PGC_SUSET, 0,
				NULL, NULL, NULL);

	DefineCustomBoolVariable("credcheck.password_ignore_case",
				gettext_noop("ignore case while password checking"),
				NULL, &password_ignore_case, false, PGC_SUSET, 0,
				NULL, NULL, NULL);

	DefineCustomStringVariable(
				"credcheck.password_not_contain",
				gettext_noop("password should not contain these characters"), NULL,
				&password_not_contain, "", PGC_SUSET, 0, NULL, NULL, NULL);

	DefineCustomStringVariable(
				"credcheck.password_contain",
				gettext_noop("password should contain these characters"), NULL,
				&password_contain, "", PGC_SUSET, 0, NULL, NULL, NULL);

#if PG_VERSION_NUM >= 120000
	DefineCustomIntVariable("credcheck.password_reuse_history",
				gettext_noop("minimum number of password changes before permitting reuse"),
				NULL, &password_reuse_history, 0, 0, 100,
				PGC_SUSET, 0, NULL, NULL, NULL);

	DefineCustomIntVariable("credcheck.password_reuse_interval",
				gettext_noop("minimum number of days elapsed before permitting reuse"),
				NULL, &password_reuse_interval, 0, 0, 730, /* max 2 years */
				PGC_SUSET, 0, NULL, NULL, NULL);
#endif

	DefineCustomIntVariable("credcheck.password_valid_until",
				gettext_noop("force use of VALID UNTIL clause in CREATE ROLE statement"
					" with a minimum number of days or set it automatically to "
					" now() + password_valid_until days in the ALTER ROLE statement"
					" when the password is changed"),
				NULL, &password_valid_until, 0, 0, INT_MAX,
				PGC_SUSET, 0, NULL, NULL, NULL);

	DefineCustomIntVariable("credcheck.password_valid_min",
				gettext_noop("number of days used for the VALID UNTIL clause of newly"
					" created roles (CREATE ROLE). When greater than zero it overrides"
					" credcheck.password_valid_until at role creation only, so new roles"
					" can be forced to change their password quickly while existing roles"
					" that change their password keep the password_valid_until window."
					" When set to 0 (default) CREATE ROLE keeps using password_valid_until."),
				NULL, &password_valid_min, 0, 0, INT_MAX,
				PGC_SUSET, 0, NULL, NULL, NULL);

	DefineCustomIntVariable("credcheck.password_valid_max",
				gettext_noop("force use of VALID UNTIL clause in CREATE ROLE statement"
					" with a maximum number of days"),
				NULL, &password_valid_max, 0, 0, INT_MAX,
				PGC_SUSET, 0, NULL, NULL, NULL);

	DefineCustomIntVariable("credcheck.password_valid_warning",
				gettext_noop("throw a warning N days before the password expires"),
				NULL, &password_valid_warning, 0, 0, INT_MAX,
				PGC_SUSET, 0, NULL, NULL, NULL);

	DefineCustomBoolVariable("credcheck.password_change_first_login",
				gettext_noop("force the user to change his password at first login"),
				NULL, &password_change_first_login, false, PGC_SUSET, 0,
				NULL, NULL, NULL);

	DefineCustomBoolVariable("credcheck_internal.force_change_password",
				gettext_noop("force the user to change his password"),
				NULL, &force_change_password, false, PGC_SUSET,
				/* DISCARD ALL must not bring back the value set at login */
				GUC_NO_RESET_ALL,
				NULL, NULL, NULL);

	DefineCustomBoolVariable("credcheck.disallow_change_password",
				gettext_noop("prevent users to change their password"),
				NULL, &disallow_change_password, false, PGC_SUSET, 0,
				NULL, NULL, NULL);

	DefineCustomBoolVariable("credcheck.superuser_nocheck",
				gettext_noop("don't do password check if the logged user is a superuser"),
				NULL, &superuser_nocheck, false, PGC_SUSET, 0,
				NULL, NULL, NULL);

}

#if PG_VERSION_NUM >= 150000
/*
 * WAL emission helpers.  Each one inserts a single fixed-size record
 * describing a mutation of the in-memory password history hash, so that
 * the change can be replayed on a standby through credcheck_rmgr_redo().
 *
 * After a crash the records are replayed since the last checkpoint over a
 * store that already contains the changes, more recent ones included. The
 * records must therefore give the final state of the entries they are about:
 * the entry exists with this date, or does not exist. The removal of all the
 * entries of a role is safe too, the ones added later have their own record.
 * A rename is written as the removal and the addition of each entry, and a
 * change of date as an addition: RENAME and TIMESTAMP records applied to "all
 * the entries of a role" were also changing the entries added later. They are
 * no longer written, but still replayed.
 *
 * Callers must hold pgph->lock in exclusive mode.
 */
static void
credcheck_xlog_pwd_add(const char *rolename, const char *password_hash,
					   TimestampTz password_date)
{
	xl_credcheck_pwd_add xlrec;

	memset(&xlrec, 0, sizeof(xlrec));
	strlcpy(xlrec.rolename, rolename, NAMEDATALEN);
	strlcpy(xlrec.password_hash, password_hash, PG_SHA256_DIGEST_STRING_LENGTH);
	xlrec.password_date = password_date;

	XLogBeginInsert();
	XLogRegisterData((char *) &xlrec, sizeof(xlrec));
	(void) XLogInsert(RM_CREDCHECK_ID, XLOG_CREDCHECK_PWD_ADD);
}

static void
credcheck_xlog_pwd_remove(const char *rolename, const char *password_hash)
{
	xl_credcheck_pwd_remove xlrec;

	memset(&xlrec, 0, sizeof(xlrec));
	strlcpy(xlrec.rolename, rolename, NAMEDATALEN);
	strlcpy(xlrec.password_hash, password_hash, PG_SHA256_DIGEST_STRING_LENGTH);

	XLogBeginInsert();
	XLogRegisterData((char *) &xlrec, sizeof(xlrec));
	(void) XLogInsert(RM_CREDCHECK_ID, XLOG_CREDCHECK_PWD_REMOVE);
}

static void
credcheck_xlog_pwd_remove_user(const char *rolename)
{
	xl_credcheck_pwd_remove_user xlrec;

	memset(&xlrec, 0, sizeof(xlrec));
	strlcpy(xlrec.rolename, rolename, NAMEDATALEN);

	XLogBeginInsert();
	XLogRegisterData((char *) &xlrec, sizeof(xlrec));
	(void) XLogInsert(RM_CREDCHECK_ID, XLOG_CREDCHECK_PWD_REMOVE_USER);
}

static void
credcheck_xlog_pwd_reset(const char *rolename)
{
	xl_credcheck_pwd_reset xlrec;

	memset(&xlrec, 0, sizeof(xlrec));
	if (rolename)
	{
		xlrec.has_user = true;
		strlcpy(xlrec.rolename, rolename, NAMEDATALEN);
	}

	XLogBeginInsert();
	XLogRegisterData((char *) &xlrec, sizeof(xlrec));

	/*
	 * pg_password_history_reset() is callable from a read-only SELECT, so
	 * the surrounding transaction will not flush WAL on commit.  Force a
	 * flush so that walsenders (and pg_current_wal_lsn() observers) see the
	 * record promptly.
	 */
	XLogFlush(XLogInsert(RM_CREDCHECK_ID, XLOG_CREDCHECK_PWD_RESET));
}

/*
 * Replay a credcheck WAL record on a standby (or during crash recovery on
 * the primary).  After applying the change to the in-memory hash we flush
 * the resulting state to the on-disk password history file, mirroring the
 * behaviour of the foreground code paths.
 */
static void
credcheck_rmgr_redo(XLogReaderState *record)
{
	uint8		info = XLogRecGetInfo(record) & ~XLR_INFO_MASK;
	char	   *rec = XLogRecGetData(record);

	if (!pgph || !pgph_hash)
		return;

	LWLockAcquire(pgph->lock, LW_EXCLUSIVE);

	switch (info)
	{
		case XLOG_CREDCHECK_PWD_ADD:
		{
			pgphHashKey key;
			pgphEntry  *entry;
			xl_credcheck_pwd_add *xlrec = (xl_credcheck_pwd_add *) rec;

			memset(&key, 0, sizeof(key));
			strlcpy(key.rolename, xlrec->rolename, NAMEDATALEN);
			strlcpy(key.password_hash, xlrec->password_hash,
					PG_SHA256_DIGEST_STRING_LENGTH);
			entry = pgph_entry_alloc(&key, xlrec->password_date);
			/* the entry can exist with another date */
			if (entry != NULL)
				entry->password_date = xlrec->password_date;
			break;
		}
		case XLOG_CREDCHECK_PWD_REMOVE:
		{
			pgphHashKey key;
			xl_credcheck_pwd_remove *xlrec = (xl_credcheck_pwd_remove *) rec;

			memset(&key, 0, sizeof(key));
			strlcpy(key.rolename, xlrec->rolename, NAMEDATALEN);
			strlcpy(key.password_hash, xlrec->password_hash,
					PG_SHA256_DIGEST_STRING_LENGTH);
			pgph_tab_remove(&key);
			break;
		}
		case XLOG_CREDCHECK_PWD_REMOVE_USER:
		{
			int32	_i;
			xl_credcheck_pwd_remove_user *xlrec = (xl_credcheck_pwd_remove_user *) rec;

			for (_i = 0; _i < (int32) pgph_hdr->capacity; _i++)
			{
				pgphEntry  *entry;

				if (!pgph_slots[_i].used)
					continue;
				entry = &pgph_slots[_i].entry;
				if (strcmp(entry->key.rolename, xlrec->rolename) == 0)
					pgph_tab_remove(&entry->key);
			}
			break;
		}
		case XLOG_CREDCHECK_PWD_RENAME:
		{
			int32	_i;
			xl_credcheck_pwd_rename *xlrec = (xl_credcheck_pwd_rename *) rec;

			for (_i = 0; _i < (int32) pgph_hdr->capacity; _i++)
			{
				pgphEntry  *entry;

				if (!pgph_slots[_i].used)
					continue;
				entry = &pgph_slots[_i].entry;
				if (strcmp(entry->key.rolename, xlrec->oldname) == 0)
				{
					pgphHashKey key;

					memset(&key, 0, sizeof(key));
					strlcpy(key.rolename, xlrec->newname, NAMEDATALEN);
					strlcpy(key.password_hash, entry->key.password_hash,
							PG_SHA256_DIGEST_STRING_LENGTH);
					pgph_tab_rekey(entry, &key);
				}
			}
			break;
		}
		case XLOG_CREDCHECK_PWD_RESET:
		{
			int32	_i;
			xl_credcheck_pwd_reset *xlrec = (xl_credcheck_pwd_reset *) rec;

			for (_i = 0; _i < (int32) pgph_hdr->capacity; _i++)
			{
				pgphEntry  *entry;

				if (!pgph_slots[_i].used)
					continue;
				entry = &pgph_slots[_i].entry;
				if (!xlrec->has_user ||
					strcmp(entry->key.rolename, xlrec->rolename) == 0)
					pgph_tab_remove(&entry->key);
			}
			break;
		}
		case XLOG_CREDCHECK_PWD_TIMESTAMP:
		{
			int32	_i;
			xl_credcheck_pwd_timestamp *xlrec = (xl_credcheck_pwd_timestamp *) rec;

			for (_i = 0; _i < (int32) pgph_hdr->capacity; _i++)
			{
				pgphEntry  *entry;

				if (!pgph_slots[_i].used)
					continue;
				entry = &pgph_slots[_i].entry;
				if (strcmp(entry->key.rolename, xlrec->rolename) == 0)
					entry->password_date = xlrec->new_timestamp;
			}
			break;
		}
		default:
			LWLockRelease(pgph->lock);
			elog(PANIC, "credcheck_rmgr_redo: unknown op code %u", info);
	}

	flush_password_history();

	LWLockRelease(pgph->lock);
}

static void
credcheck_rmgr_desc(StringInfo buf, XLogReaderState *record)
{
	char	   *rec = XLogRecGetData(record);
	uint8		info = XLogRecGetInfo(record) & ~XLR_INFO_MASK;

	switch (info)
	{
		case XLOG_CREDCHECK_PWD_ADD:
		{
			xl_credcheck_pwd_add *xlrec = (xl_credcheck_pwd_add *) rec;

			appendStringInfo(buf, "add role \"%s\"", xlrec->rolename);
			break;
		}
		case XLOG_CREDCHECK_PWD_REMOVE:
		{
			xl_credcheck_pwd_remove *xlrec = (xl_credcheck_pwd_remove *) rec;

			appendStringInfo(buf, "remove role \"%s\"", xlrec->rolename);
			break;
		}
		case XLOG_CREDCHECK_PWD_REMOVE_USER:
		{
			xl_credcheck_pwd_remove_user *xlrec = (xl_credcheck_pwd_remove_user *) rec;

			appendStringInfo(buf, "remove user \"%s\"", xlrec->rolename);
			break;
		}
		case XLOG_CREDCHECK_PWD_RENAME:
		{
			xl_credcheck_pwd_rename *xlrec = (xl_credcheck_pwd_rename *) rec;

			appendStringInfo(buf, "rename \"%s\" to \"%s\"",
							 xlrec->oldname, xlrec->newname);
			break;
		}
		case XLOG_CREDCHECK_PWD_RESET:
		{
			xl_credcheck_pwd_reset *xlrec = (xl_credcheck_pwd_reset *) rec;

			if (xlrec->has_user)
				appendStringInfo(buf, "reset user \"%s\"", xlrec->rolename);
			else
				appendStringInfoString(buf, "reset all");
			break;
		}
		case XLOG_CREDCHECK_PWD_TIMESTAMP:
		{
			xl_credcheck_pwd_timestamp *xlrec = (xl_credcheck_pwd_timestamp *) rec;

			appendStringInfo(buf, "timestamp user \"%s\"", xlrec->rolename);
			break;
		}
	}
}

static const char *
credcheck_rmgr_identify(uint8 info)
{
	switch (info & ~XLR_INFO_MASK)
	{
		case XLOG_CREDCHECK_PWD_ADD:
			return "PWD_ADD";
		case XLOG_CREDCHECK_PWD_REMOVE:
			return "PWD_REMOVE";
		case XLOG_CREDCHECK_PWD_REMOVE_USER:
			return "PWD_REMOVE_USER";
		case XLOG_CREDCHECK_PWD_RENAME:
			return "PWD_RENAME";
		case XLOG_CREDCHECK_PWD_RESET:
			return "PWD_RESET";
		case XLOG_CREDCHECK_PWD_TIMESTAMP:
			return "PWD_TIMESTAMP";
	}
	return NULL;
}
#endif		/* PG_VERSION_NUM >= 150000 */

#if PG_VERSION_NUM >= 120000

static void
rename_user_in_history(const char *username, const char *newname)
{
	pgphEntry  *entry;
	int32	_i;
	int	 num_changed = 0;

	/*
	 * Always follow the role, even when the reuse policy is not enabled in
	 * this session: the policy GUCs can be set per role or per session, and
	 * entries left behind would be inherited by a future role with the same
	 * name.
	 */
	Assert(username != NULL);
	Assert(newname != NULL);

	/* Safety check ... shouldn't get here unless shmem is set up. */
	if (!pgph || !pgph_hash)
		return;

	elog(DEBUG1, "renaming user %s to %s into password history", username, newname);

	LWLockAcquire(pgph->lock, LW_EXCLUSIVE);

	for (_i = 0; _i < (int32) pgph_hdr->capacity; _i++)
	{
		if (!pgph_slots[_i].used)
			continue;
		entry = &pgph_slots[_i].entry;
		/* update the key of matching entries */
		if (strcmp(entry->key.rolename, username) == 0)
		{
			pgphHashKey key;
			memset(&key, 0, sizeof(key));
			strcpy(key.rolename, newname) ;
			strcpy(key.password_hash, entry->key.password_hash);
#if PG_VERSION_NUM >= 150000
			credcheck_xlog_pwd_remove(username, key.password_hash);
			credcheck_xlog_pwd_add(newname, key.password_hash, entry->password_date);
#endif
			pgph_tab_rekey(entry, &key);
			num_changed++;
		}
	}

	if (num_changed > 0)
	{
		elog(DEBUG1, "%d entries in paswword history hash table have been mofidied for user %s",
													num_changed,
													username);

		/* Flush the new entry to disk */
		flush_password_history();
	}

	LWLockRelease(pgph->lock);
}

/*
 * qsort comparator for sorting into increasing usage order
 */
#if PG_VERSION_NUM >= 120000
static int
entry_cmp(const void *lhs, const void *rhs)
{
	TimestampTz l_password_date = (*(pgphEntry *const *) lhs)->password_date;
	TimestampTz r_password_date = (*(pgphEntry *const *) rhs)->password_date;

	if (l_password_date < r_password_date)
		return -1;
	else if (l_password_date > r_password_date)
		return +1;
	else
		return 0;
}
#endif


static void
remove_user_from_history(const char *username)
{
	int32	num_removed = 0;
	pgphEntry  *entry;
	int32	_i;

	/*
	 * Always follow the role, even when the reuse policy is not enabled in
	 * this session: the policy GUCs can be set per role or per session, and
	 * entries left behind would be inherited by a future role with the same
	 * name.
	 */
	Assert(username != NULL);

	/* Safety check ... shouldn't get here unless shmem is set up. */
	if (!pgph || !pgph_hash)
		return;

	elog(DEBUG1, "removing user %s from password history", username);

	/* Lookup the hash table entry with exclusive lock. */
	LWLockAcquire(pgph->lock, LW_EXCLUSIVE);

	/* Scan all slots to find the entries to remove */
	for (_i = 0; _i < (int32) pgph_hdr->capacity; _i++)
	{
		if (!pgph_slots[_i].used)
			continue;
		entry = &pgph_slots[_i].entry;
		if (strcmp(entry->key.rolename, username) == 0)
		{
			pgph_tab_remove(&entry->key);
			num_removed++;
		}
	}

	/* Flush the new entry to disk */
	if (num_removed > 0)
	{
#if PG_VERSION_NUM >= 150000
		credcheck_xlog_pwd_remove_user(username);
#endif
		flush_password_history();
	}

	LWLockRelease(pgph->lock);
}

/*
 * Transactional password history.
 *
 * CREATE/ALTER/RENAME/DROP ROLE do not change the shared password history
 * directly: they queue operations in a backend-local list that is applied, in
 * order, once the transaction is committed (XACT_EVENT_COMMIT) and discarded
 * when it aborts. Each operation records the nesting level of the
 * (sub)transaction that queued it, so that ROLLBACK TO SAVEPOINT and PL/pgSQL
 * exception blocks discard their own operations only.
 *
 * The reuse check of a password reads the committed history with the pending
 * operations of the current transaction replayed over it, so that a
 * transaction sees its own changes (for example DROP ROLE x then CREATE ROLE x
 * in the same transaction).
 */
typedef enum PhOpKind
{
	PH_OP_SAVE,					/* trim the role's history then add a password */
	PH_OP_RENAME,				/* move the history of a role to a new name */
	PH_OP_DROP					/* remove the history of a role */
} PhOpKind;

typedef struct PhPendingOp
{
	PhOpKind	kind;
	int			nestlevel;		/* (sub)transaction that queued the operation */
	char		rolename[NAMEDATALEN];
	char		newname[NAMEDATALEN];	/* PH_OP_RENAME */
	Oid			roleid;			/* PH_OP_DROP */
	char		password_hash[PG_SHA256_DIGEST_STRING_LENGTH];	/* PH_OP_SAVE */
	TimestampTz date;			/* PH_OP_SAVE: date of the password change */
	int			reuse_history;	/* PH_OP_SAVE: policy when it was queued */
	int			reuse_interval;
} PhPendingOp;

/* Pending operations of the current transaction, in TopTransactionContext */
static List *ph_pending = NIL;

/* Copy of a history entry, used to replay the pending operations locally */
typedef struct PhLocalEntry
{
	char		rolename[NAMEDATALEN];
	char		password_hash[PG_SHA256_DIGEST_STRING_LENGTH];
	TimestampTz date;
	bool		used;
} PhLocalEntry;

/*
 * Decide which entries of a role must be removed before a new password is
 * added: the oldest entries beyond credcheck.password_reuse_history, except
 * those still within credcheck.password_reuse_interval days. 'dates' is sorted
 * into increasing order. This is the rule credcheck has always applied.
 */
static void
ph_trim_select(const TimestampTz *dates, int n, int reuse_history,
			   int reuse_interval, TimestampTz now, bool *remove)
{
	int			i;

	for (i = 0; i < n; i++)
	{
		bool		keep = false;

		remove[i] = false;

		/* if we have a retention delay keep the entries that have not expired */
		if (reuse_interval > 0)
		{
			float8		age;

			age = ((float8) (now - dates[i])) / 1000000.0;	/* in seconds */
			age /= 86400;	/* in days */
			if (reuse_interval >= (int) age)
				keep = true;
		}

		/* remove the entries that exceed the history size */
		if (!keep && (n - i) >= reuse_history)
			remove[i] = true;
	}
}

/* qsort comparator on slot numbers: by role, then oldest password first */
static int
ph_slot_cmp(const void *lhs, const void *rhs)
{
	const pgphEntry *l = &pgph_slots[*(const int32 *) lhs].entry;
	const pgphEntry *r = &pgph_slots[*(const int32 *) rhs].entry;
	int			cmp = strcmp(l->key.rolename, r->key.rolename);

	if (cmp != 0)
		return cmp;
	if (l->password_date != r->password_date)
		return (l->password_date < r->password_date) ? -1 : 1;
	return 0;
}

/*
 * Make room in a full history: remove the oldest password of the role that has
 * the most entries. With credcheck.password_reuse_interval a role can add as
 * many passwords as it wants, it must not prevent the ones of the other roles
 * from being saved. The caller holds pgph->lock exclusively and the transaction
 * is committed: no error is allowed.
 */
static void
ph_evict_oldest(void)
{
	int32	   *idx;
	int32		n = 0;
	int32		i;
	int32		start = 0;
	int32		victim = -1;
	int32		most = 0;
	pgphEntry  *entry;

	idx = palloc_extended(pgph_hdr->capacity * sizeof(int32), MCXT_ALLOC_NO_OOM);
	if (idx == NULL)
		return;

	for (i = 0; i < (int32) pgph_hdr->capacity; i++)
	{
		if (pgph_slots[i].used)
			idx[n++] = i;
	}
	qsort(idx, n, sizeof(int32), ph_slot_cmp);

	for (i = 1; i <= n; i++)
	{
		if (i < n && strcmp(pgph_slots[idx[i]].entry.key.rolename,
							pgph_slots[idx[start]].entry.key.rolename) == 0)
			continue;

		/* end of the entries of a role; same number: the oldest password */
		if (i - start > most ||
			(i - start == most && pgph_slots[idx[start]].entry.password_date <
			 pgph_slots[victim].entry.password_date))
		{
			most = i - start;
			victim = idx[start];
		}
		start = i;
	}
	pfree(idx);
	if (victim < 0)
		return;

	entry = &pgph_slots[victim].entry;
	ereport(LOG,
			(errmsg("password history is full, removing the oldest password of role \"%s\"",
					entry->key.rolename),
			 errhint("You should increase credcheck.history_max_size.")));
#if PG_VERSION_NUM >= 150000
	credcheck_xlog_pwd_remove(entry->key.rolename, entry->key.password_hash);
#endif
	pgph_tab_remove(&entry->key);
}

/*
 * Apply a PH_OP_SAVE operation to the shared history: trim the history of the
 * role then add the new password.
 */
static void
ph_shared_save(const PhPendingOp *op)
{
	pgphEntry **entries = NULL;
	TimestampTz *dates = NULL;
	bool	   *remove = NULL;
	pgphHashKey key;
	int			nentries = 0;
	int			n = 0;
	int			nchanged = 0;
	int32		_i;

	if (!pgph || !pgph_hash)
		return;

	LWLockAcquire(pgph->lock, LW_EXCLUSIVE);

	for (_i = 0; _i < (int32) pgph_hdr->capacity; _i++)
	{
		if (pgph_slots[_i].used &&
			strcmp(pgph_slots[_i].entry.key.rolename, op->rolename) == 0)
			nentries++;
	}

	/*
	 * Without memory the old entries are not removed this time, but the new
	 * password must be added.
	 */
	if (nentries > 0)
	{
		entries = palloc_extended(nentries * sizeof(pgphEntry *), MCXT_ALLOC_NO_OOM);
		dates = palloc_extended(nentries * sizeof(TimestampTz), MCXT_ALLOC_NO_OOM);
		remove = palloc_extended(nentries * sizeof(bool), MCXT_ALLOC_NO_OOM);
	}

	if (entries != NULL && dates != NULL && remove != NULL)
	{
		for (_i = 0; _i < (int32) pgph_hdr->capacity && n < nentries; _i++)
		{
			if (pgph_slots[_i].used &&
				strcmp(pgph_slots[_i].entry.key.rolename, op->rolename) == 0)
				entries[n++] = &pgph_slots[_i].entry;
		}
		qsort(entries, n, sizeof(pgphEntry *), entry_cmp);
		for (_i = 0; _i < n; _i++)
			dates[_i] = entries[_i]->password_date;
		ph_trim_select(dates, n, op->reuse_history, op->reuse_interval,
					   GetCurrentTimestamp(), remove);

		for (_i = 0; _i < n; _i++)
		{
			if (!remove[_i])
				continue;
			elog(DEBUG1, "removing entry from the history (%s)",
				 entries[_i]->key.rolename);
#if PG_VERSION_NUM >= 150000
			credcheck_xlog_pwd_remove(entries[_i]->key.rolename,
									  entries[_i]->key.password_hash);
#endif
			pgph_tab_remove(&entries[_i]->key);
			nchanged++;
		}
	}
	if (entries != NULL)
		pfree(entries);
	if (dates != NULL)
		pfree(dates);
	if (remove != NULL)
		pfree(remove);

	/* add the new password, unless it is already there */
	memset(&key, 0, sizeof(key));
	strlcpy(key.rolename, op->rolename, NAMEDATALEN);
	strlcpy(key.password_hash, op->password_hash, PG_SHA256_DIGEST_STRING_LENGTH);
	if (pgph_tab_find(&key) == NULL && pgph_hdr->freehead == -1)
		ph_evict_oldest();
	if (pgph_tab_find(&key) == NULL && pgph_entry_alloc(&key, op->date) != NULL)
	{
		elog(DEBUG1, "Add new entry in history hash table: (%s, '%s')",
			 op->rolename, timestamptz_to_str(op->date));
#if PG_VERSION_NUM >= 150000
		credcheck_xlog_pwd_add(op->rolename, op->password_hash, op->date);
#endif
		nchanged++;
	}

	if (nchanged > 0)
		flush_password_history();

	LWLockRelease(pgph->lock);
}

/*
 * Apply the pending operations to the shared history, in order. This is called
 * once the transaction is committed, where any error is a PANIC: nothing here
 * can allocate memory without a fallback, or access the catalogs.
 */
static void
ph_apply_pending(void)
{
	List	   *ops = ph_pending;
	ListCell   *lc;

	ph_pending = NIL;

	if (ops == NIL)
		return;

	foreach(lc, ops)
	{
		PhPendingOp *op = (PhPendingOp *) lfirst(lc);

		switch (op->kind)
		{
			case PH_OP_SAVE:
				ph_shared_save(op);
				break;
			case PH_OP_RENAME:
				rename_user_in_history(op->rolename, op->newname);
				break;
			case PH_OP_DROP:
				remove_user_from_history(op->rolename);
				pgaf_forget_role(op->roleid);
				break;
		}
	}

#if PG_VERSION_NUM >= 150000
	/* the WAL has been flushed by the commit before these records */
	XLogFlush(XactLastRecEnd);
	XactLastRecEnd = 0;
#endif
}

/* Queue an operation for the current (sub)transaction. */
static void
ph_queue(PhOpKind kind, const char *rolename, const char *newname,
		 const char *password_hash)
{
	MemoryContext oldcxt = MemoryContextSwitchTo(TopTransactionContext);
	PhPendingOp *op = (PhPendingOp *) palloc0(sizeof(PhPendingOp));

	op->kind = kind;
	op->nestlevel = GetCurrentTransactionNestLevel();
	strlcpy(op->rolename, rolename, NAMEDATALEN);
	if (newname)
		strlcpy(op->newname, newname, NAMEDATALEN);
	if (password_hash)
		strlcpy(op->password_hash, password_hash, PG_SHA256_DIGEST_STRING_LENGTH);
	op->date = GetCurrentTimestamp();
	op->reuse_history = password_reuse_history;
	op->reuse_interval = password_reuse_interval;

	ph_pending = lappend(ph_pending, op);

	MemoryContextSwitchTo(oldcxt);
}

/*
 * Queue the history changes of an ALTER ROLE ... RENAME or DROP ROLE that has
 * been executed. drop_oids are the OID that the dropped roles had, in the same
 * order as in the statement. They do not depend on the policy: entries left under the old
 * name would no longer apply to the role.
 */
static void
ph_queue_role_change(Node *parsetree, List *drop_oids)
{
	if (IsA(parsetree, RenameStmt))
	{
		RenameStmt *stmt = (RenameStmt *) parsetree;

		if (stmt->renameType == OBJECT_ROLE && stmt->newname != NULL)
			ph_queue(PH_OP_RENAME, stmt->subname, stmt->newname, NULL);
	}
	else if (IsA(parsetree, DropRoleStmt))
	{
		ListCell   *item;
		ListCell   *oid;

		forboth(item, ((DropRoleStmt *) parsetree)->roles, oid, drop_oids)
		{
			RoleSpec   *rolspec = lfirst(item);

			if (rolspec->rolename != NULL)
			{
				ph_queue(PH_OP_DROP, rolspec->rolename, NULL, NULL);
				((PhPendingOp *) llast(ph_pending))->roleid = lfirst_oid(oid);
			}
		}
	}
}

/* Does the list of names contain this one? */
static bool
ph_name_in_list(List *names, const char *name)
{
	ListCell   *lc;

	foreach(lc, names)
	{
		if (strcmp((char *) lfirst(lc), name) == 0)
			return true;
	}
	return false;
}

/*
 * Return a local copy of the history of the roles involved in the pending
 * operations of the transaction and of 'username', with the pending
 * operations replayed over it. *nentries receives the array size; entries
 * with used == false have been removed.
 */
static PhLocalEntry *
ph_effective_history(const char *username, int *nentries)
{
	List	   *names = list_make1(pstrdup(username));
	PhLocalEntry *local;
	int			n = 0;
	int			size;
	ListCell   *lc;
	int32		_i;

	foreach(lc, ph_pending)
	{
		PhPendingOp *op = (PhPendingOp *) lfirst(lc);

		if (!ph_name_in_list(names, op->rolename))
			names = lappend(names, pstrdup(op->rolename));
		if (op->kind == PH_OP_RENAME && !ph_name_in_list(names, op->newname))
			names = lappend(names, pstrdup(op->newname));
	}

	/* committed entries of these roles, room for the pending saves */
	size = list_length(ph_pending) + 1;
	LWLockAcquire(pgph->lock, LW_SHARED);
	for (_i = 0; _i < (int32) pgph_hdr->capacity; _i++)
	{
		if (pgph_slots[_i].used &&
			ph_name_in_list(names, pgph_slots[_i].entry.key.rolename))
			size++;
	}
	local = (PhLocalEntry *) palloc0(size * sizeof(PhLocalEntry));
	for (_i = 0; _i < (int32) pgph_hdr->capacity && n < size; _i++)
	{
		pgphEntry  *entry = &pgph_slots[_i].entry;

		if (!pgph_slots[_i].used || !ph_name_in_list(names, entry->key.rolename))
			continue;
		strlcpy(local[n].rolename, entry->key.rolename, NAMEDATALEN);
		strlcpy(local[n].password_hash, entry->key.password_hash,
				PG_SHA256_DIGEST_STRING_LENGTH);
		local[n].date = entry->password_date;
		local[n].used = true;
		n++;
	}
	LWLockRelease(pgph->lock);

	/* replay the pending operations */
	foreach(lc, ph_pending)
	{
		PhPendingOp *op = (PhPendingOp *) lfirst(lc);

		switch (op->kind)
		{
			case PH_OP_SAVE:
			{
				int		   *idx = palloc(Max(n, 1) * sizeof(int));
				TimestampTz *dates = palloc(Max(n, 1) * sizeof(TimestampTz));
				bool	   *remove = palloc(Max(n, 1) * sizeof(bool));
				bool		found = false;
				int			m = 0;
				int			i,
							j;

				for (i = 0; i < n; i++)
				{
					if (local[i].used && strcmp(local[i].rolename, op->rolename) == 0)
						idx[m++] = i;
				}
				/* sort the role's entries into increasing date order */
				for (i = 1; i < m; i++)
				{
					int			k = idx[i];

					for (j = i - 1; j >= 0 && local[idx[j]].date > local[k].date; j--)
						idx[j + 1] = idx[j];
					idx[j + 1] = k;
				}
				for (i = 0; i < m; i++)
					dates[i] = local[idx[i]].date;
				ph_trim_select(dates, m, op->reuse_history, op->reuse_interval,
							   GetCurrentTimestamp(), remove);
				for (i = 0; i < m; i++)
				{
					if (remove[i])
						local[idx[i]].used = false;
				}
				for (i = 0; i < n; i++)
				{
					if (local[i].used && strcmp(local[i].rolename, op->rolename) == 0
						&& strcmp(local[i].password_hash, op->password_hash) == 0)
						found = true;
				}
				if (!found && n < size)
				{
					strlcpy(local[n].rolename, op->rolename, NAMEDATALEN);
					strlcpy(local[n].password_hash, op->password_hash,
							PG_SHA256_DIGEST_STRING_LENGTH);
					local[n].date = op->date;
					local[n].used = true;
					n++;
				}
				pfree(idx);
				pfree(dates);
				pfree(remove);
				break;
			}
			case PH_OP_RENAME:
				for (_i = 0; _i < n; _i++)
				{
					if (local[_i].used && strcmp(local[_i].rolename, op->rolename) == 0)
						strlcpy(local[_i].rolename, op->newname, NAMEDATALEN);
				}
				break;
			case PH_OP_DROP:
				for (_i = 0; _i < n; _i++)
				{
					if (local[_i].used && strcmp(local[_i].rolename, op->rolename) == 0)
						local[_i].used = false;
				}
				break;
		}
	}

	list_free_deep(names);
	*nentries = n;
	return local;
}

/*
 * Hash of a password stored in the history. The salt is the OID of the role:
 * unlike its name it does not change when the role is renamed, and it is
 * preserved by pg_upgrade. Up to credcheck 6.0 the salt was the role name, see
 * ph_legacy_password_hash(). Before PostgreSQL 14 str_to_sha256() does not use
 * the salt.
 */
static char *
ph_password_hash(const char *password, Oid roleid)
{
	char		salt[32];

	snprintf(salt, sizeof(salt), "oid:%u", roleid);
	return str_to_sha256(password, salt);
}

/*
 * Hash of a password salted with the role name, as stored by credcheck up to
 * 6.0. Such entries can not be converted without the password: they are still
 * matched until they leave the history, but no longer after the role has been
 * renamed.
 */
static char *
ph_legacy_password_hash(const char *password, const char *rolename)
{
	return str_to_sha256(password, rolename);
}

/*
 * Check if the password can be used by the role following the reuse policy,
 * raise an error if it can not. 'roleid' is the OID of the role, InvalidOid
 * when it does not exist yet (CREATE ROLE). Return true when the password
 * must be saved into the history once the statement has succeeded, its hash
 * is then computed with ph_password_hash().
 */
static bool
check_password_reuse(const char *username, Oid roleid, const char *password)
{
	PhLocalEntry *local;
	char	   *encrypted_password;
	char	   *legacy_password;
	bool		found = false;
	int			n;
	int			i;

	Assert(username != NULL);

	if (password == NULL)
		return false;

	if (password_reuse_history == 0 && password_reuse_interval == 0)
		return false;

	/* Safety check... */
	if (!pgph || !pgph_hash)
		return false;

	/*
	 * Hash the password with the role OID, and with the role name to match
	 * the entries stored by previous versions. A role that does not exist yet
	 * can only have entries left by a previous role of the same name.
	 */
	encrypted_password = OidIsValid(roleid) ?
		ph_password_hash(password, roleid) : NULL;
	legacy_password = ph_legacy_password_hash(password, username);

	elog(DEBUG1, "Looking for a registered password for username = '%s'", username);

	local = ph_effective_history(username, &n);
	for (i = 0; i < n && !found; i++)
	{
		if (!local[i].used || strcmp(local[i].rolename, username) != 0)
			continue;
		if (strcmp(local[i].password_hash, legacy_password) != 0
			&& (encrypted_password == NULL
				|| strcmp(local[i].password_hash, encrypted_password) != 0))
			continue;

		found = true;

		/* an entry older than the reuse interval does not count */
		if (password_reuse_interval > 0)
		{
			float8		age;

			age = ((float8) (GetCurrentTimestamp() - local[i].date)) / 1000000.0;
			age /= 86400;
			if (password_reuse_interval < (int) age)
			{
				elog(DEBUG1, "this history entry has expired");
				found = false;
			}
		}
	}
	pfree(local);

	if (found)
		ereport(ERROR,
			(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
				errmsg(gettext_noop("Cannot use this credential following the password reuse policy"))));

	if (encrypted_password)
		pfree(encrypted_password);
	pfree(legacy_password);

	return true;
}

/* Apply or discard the pending history operations at transaction end. */
static void
ph_xact_callback(XactEvent event, void *arg)
{
	switch (event)
	{
		case XACT_EVENT_PRE_COMMIT:
		case XACT_EVENT_PARALLEL_PRE_COMMIT:
			break;
		case XACT_EVENT_COMMIT:

			/*
			 * The commit can still fail after XACT_EVENT_PRE_COMMIT, on a
			 * serialization failure for example, so wait until it is done
			 * (issue #116). The lock on the role is still held here. The
			 * transaction can no longer be aborted: ph_apply_pending() must
			 * not raise an error.
			 */
			ph_apply_pending();
			break;
		case XACT_EVENT_PRE_PREPARE:
			if (ph_pending != NIL)
				ereport(ERROR,
						(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
						 errmsg("cannot PREPARE a transaction that has changed the credcheck password history")));
			break;
		default:
			/* abort or prepare done: the list memory is gone */
			ph_pending = NIL;
			break;
	}
}

/* Discard or hand over the operations of a subtransaction at its end. */
static void
ph_subxact_callback(SubXactEvent event, SubTransactionId mySubid,
					SubTransactionId parentSubid, void *arg)
{
	int			level = GetCurrentTransactionNestLevel();
	List	   *kept = NIL;
	ListCell   *lc;
	MemoryContext oldcxt;

	if (ph_pending == NIL)
		return;

	if (event == SUBXACT_EVENT_COMMIT_SUB)
	{
		foreach(lc, ph_pending)
		{
			PhPendingOp *op = (PhPendingOp *) lfirst(lc);

			if (op->nestlevel >= level)
				op->nestlevel = level - 1;
		}
	}
	else if (event == SUBXACT_EVENT_ABORT_SUB)
	{
		oldcxt = MemoryContextSwitchTo(TopTransactionContext);
		foreach(lc, ph_pending)
		{
			PhPendingOp *op = (PhPendingOp *) lfirst(lc);

			if (op->nestlevel < level)
				kept = lappend(kept, op);
			else
				pfree(op);
		}
		list_free(ph_pending);
		ph_pending = kept;
		MemoryContextSwitchTo(oldcxt);
	}
}
#endif

/* Return the number of days between current timestamp and the date given as parameter */
static int
check_valid_until(char *valid_until_date)
{
	int days = 0;

	elog(DEBUG1, "option VALID UNTIL date: %s", valid_until_date);

	if (valid_until_date)
	{
		Datum	   validUntil_datum;
		TimestampTz	dt_now = GetCurrentTimestamp();
		TimestampTz	valid_date;
		float8	  result;

		validUntil_datum = DirectFunctionCall3(timestamptz_in,
									CStringGetDatum(valid_until_date),
									ObjectIdGetDatum(InvalidOid),
									Int32GetDatum(-1));
		valid_date = DatumGetTimestampTz(validUntil_datum);

		result = ((float8) (valid_date - dt_now)) / 1000000.0; /* in seconds */
		result /= 86400; /* in days */
		days = (int) result;

		elog(DEBUG1, "option VALID UNTIL in days: %d", days);
	}

	return days;
}

static void
check_password(const char *username, const char *password,
			   PasswordType password_type, Datum validuntil_time,
			   bool validuntil_null)
{

	switch (password_type)
	{
		case PASSWORD_TYPE_PLAINTEXT:
		{
#ifdef USE_CRACKLIB
			const char *reason;
#endif
			/*
			 * Don't do any password check if the role is whitelisted or if the
			 * statement is exempted by credcheck.superuser_nocheck. Do not call
			 * superuser() here: a role that changes its own password can be
			 * temporarily elevated by cc_ProcessUtility().
			 */
			if (nocheck_running ||
				is_in_whitelist((char *)username, username_whitelist))
				break;

			username_check(username, password);
			if (password != NULL)
			{
				password_check(username, password);
#ifdef USE_CRACKLIB
				/* call cracklib to check password */
				if ((reason = FascistCheck(password, CRACKLIB_DICTPATH)))
					ereport(ERROR,
							(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
							 errmsg("password is easily cracked"),
							 errdetail_log("cracklib diagnostic: %s", reason)));
#endif
			}
			break;
		}
		default:
			/* pg_upgrade restores verifiers already accepted by the old cluster */
			if (!encrypted_password_allowed && !IsBinaryUpgrade)
				ereport(ERROR,
					(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
						errmsg(gettext_noop("password type is not a plain text"))));
			break;
	}

	/* Continue with the checks of the other modules, passwordcheck for example */
	if (prev_check_password_hook)
		prev_check_password_hook(username, password, password_type,
								 validuntil_time, validuntil_null);
}

/*
 * ===========================================================================
 * lastlog implementation
 * ===========================================================================
 */

/* Accessor: pointer to record slot i inside the mmap region (index-based). */
static inline LastlogEntry *
ll_slot(uint32 i)
{
	return (LastlogEntry *) (ll_mmap_base
							 + MAXALIGN(sizeof(LastlogFileHeader))
							 + (Size) i * ll_record_stride);
}

/*
 * Estimate anonymous shared memory needed by lastlog (control struct + live
 * sessions array + per-session query buffers).  The history ring itself does
 * NOT live here: it is the memory-mapped file.
 */
static Size
lastlog_memsize(void)
{
	Size	size;
	int		nbackends = MaxBackends;

	if (!lastlog_enabled)
		return 0;

#if PG_VERSION_NUM < 150000
	/*
	 * Before PostgreSQL 15 the memory is requested from _PG_init(), when
	 * MaxBackends is not computed yet. Use what InitializeMaxBackends() will
	 * compute, or the request does not cover the per-backend arrays.
	 */
	if (nbackends == 0)
		nbackends = MaxConnections + autovacuum_max_workers + 1 +
			max_worker_processes + max_wal_senders;
#endif

	size = offsetof(LastlogShared, active);
	size = add_size(size, mul_size(nbackends, sizeof(LastlogActive)));
	/* one query buffer per backend */
	size = add_size(size, mul_size(nbackends, (Size) lastlog_query_size));
	return MAXALIGN(size);
}

/*
 * Map (creating/sizing if necessary) the lastlog history file.  Runs in every
 * process that executes the shmem startup hook; the mapping is process-local.
 */
static void
lastlog_mmap_attach(void)
{
	Size	filesize;

	filesize = MAXALIGN(sizeof(LastlogFileHeader))
		+ (Size) lastlog_max * ll_record_stride;
	/* round up to a multiple of BLCKSZ to please pgBackRest backups */
	filesize = TYPEALIGN(BLCKSZ, filesize);
	ll_mmap_size = filesize;

#ifndef WIN32
	{
		int		fd;

		fd = BasicOpenFile(LASTLOG_DUMP_FILE, O_RDWR | O_CREAT | PG_BINARY);
		if (fd < 0)
			ereport(FATAL,
					(errcode_for_file_access(),
					 errmsg("could not open lastlog file \"%s\": %m",
							LASTLOG_DUMP_FILE)));

		if (ftruncate(fd, (off_t) filesize) != 0)
		{
			int		save_errno = errno;

			close(fd);
			errno = save_errno;
			ereport(FATAL,
					(errcode_for_file_access(),
					 errmsg("could not size lastlog file \"%s\": %m",
							LASTLOG_DUMP_FILE)));
		}

		ll_mmap_base = mmap(NULL, filesize, PROT_READ | PROT_WRITE,
							MAP_SHARED, fd, 0);
		close(fd);				/* the mapping outlives the fd */
		if (ll_mmap_base == MAP_FAILED)
		{
			ll_mmap_base = NULL;
			ereport(FATAL,
					(errcode_for_file_access(),
					 errmsg("could not mmap lastlog file \"%s\": %m",
							LASTLOG_DUMP_FILE)));
		}
	}
#else
	/*
	 * Windows path: must be implemented with CreateFileMapping /
	 * MapViewOfFile on a real file handle (not the paging file).  Left as a
	 * follow-up; mmap-based persistence is currently POSIX-only.
	 */
	ereport(FATAL,
			(errmsg("credcheck.lastlog is not yet supported on Windows")));
#endif

	ll_hdr = (LastlogFileHeader *) ll_mmap_base;
}

/* Initialise (or reset) the mmap header.  Caller holds the lastlog lock. */
static void
lastlog_init_header(void)
{
	memset(ll_mmap_base, 0, ll_mmap_size);
	ll_hdr->magic = LASTLOG_FILE_HEADER;
	ll_hdr->version = LASTLOG_VERSION;
	ll_hdr->record_stride = ll_record_stride;
	ll_hdr->capacity = lastlog_max;
	ll_hdr->head = 0;
	ll_hdr->nused = 0;
	ll_hdr->seqno = 0;
	ll_hdr->clean_shutdown = false;
}

/*
 * Check the content of an existing file, for the same reasons as
 * pgph_tab_rebuild(): the position of the next record is found again from the
 * sequence numbers and all the strings are terminated.
 */
static void
lastlog_check_ring(void)
{
	uint32		i;
	uint32		last = 0;
	uint64		seqno = 0;

	for (i = 0; i < ll_hdr->capacity; i++)
	{
		LastlogEntry *e = ll_slot(i);

		if (e->seqno == 0)
			continue;
		e->username[NAMEDATALEN - 1] = '\0';
		e->remote_host[LASTLOG_HOST_LEN - 1] = '\0';
		((char *) e)[ll_record_stride - 1] = '\0';
		if (e->seqno > seqno)
		{
			seqno = e->seqno;
			last = i;
		}
	}

	ll_hdr->seqno = seqno;
	ll_hdr->head = (seqno == 0) ? 0 : (last + 1) % ll_hdr->capacity;
	/* the empty records are ignored by the readers */
	ll_hdr->nused = (seqno == 0) ? 0 : ll_hdr->capacity;
}

/*
 * The layout of the file depends on credcheck.lastlog_max and
 * credcheck.lastlog_query_size. When one of them has changed read the whole
 * file in a malloc'd buffer, before it is mapped and resized, so that
 * lastlog_restore() can copy its records in the new layout. Returns NULL when
 * there is nothing to convert.
 */
static char *
lastlog_slurp_resized(void)
{
	FILE	   *f;
	LastlogFileHeader hdr;
	Size		size;
	char	   *buf;

	f = AllocateFile(LASTLOG_DUMP_FILE, PG_BINARY_R);
	if (f == NULL)
		return NULL;

	if (fread(&hdr, sizeof(hdr), 1, f) != 1
		|| hdr.magic != LASTLOG_FILE_HEADER || hdr.version != LASTLOG_VERSION
		|| (hdr.record_stride == ll_record_stride
			&& hdr.capacity == (uint32) lastlog_max)
		|| hdr.capacity == 0 || hdr.capacity > INT_MAX / 4096
		|| hdr.record_stride <= LASTLOG_BASE_SIZE
		|| hdr.record_stride > MAXALIGN(LASTLOG_BASE_SIZE + 1024 * 1024))
	{
		FreeFile(f);
		return NULL;
	}

	size = MAXALIGN(sizeof(LastlogFileHeader)) +
		(Size) hdr.capacity * hdr.record_stride;
	buf = malloc(size);
	if (buf == NULL)
		ereport(LOG,
				(errcode(ERRCODE_OUT_OF_MEMORY),
				 errmsg("credcheck: out of memory resizing the lastlog, the history is lost")));
	else if (fseeko(f, 0, SEEK_SET) != 0 || fread(buf, 1, size, f) != size)
	{
		ereport(LOG,
				(errmsg("credcheck: could not read the lastlog file, the history is lost")));
		free(buf);
		buf = NULL;
	}
	FreeFile(f);

	return buf;
}

/*
 * Copy the records returned by lastlog_slurp_resized() in the new file, that
 * has just been initialized, from the oldest to the most recent. When the new
 * file is smaller the oldest are overwritten.
 */
static void
lastlog_restore(const char *old)
{
	const LastlogFileHeader *hdr = (const LastlogFileHeader *) old;
	const char *records = old + MAXALIGN(sizeof(LastlogFileHeader));
	uint32		first = 0;
	uint64		min_seqno = 0;
	uint32		i;
	Size		query_len = Min(hdr->record_stride, ll_record_stride) - LASTLOG_BASE_SIZE;

	/* the oldest record, do not rely on the position found in the header */
	for (i = 0; i < hdr->capacity; i++)
	{
		const LastlogEntry *e = (const LastlogEntry *)
			(records + (Size) i * hdr->record_stride);

		if (e->seqno != 0 && (min_seqno == 0 || e->seqno < min_seqno))
		{
			min_seqno = e->seqno;
			first = i;
		}
	}

	for (i = 0; i < hdr->capacity; i++)
	{
		const LastlogEntry *e = (const LastlogEntry *)
			(records + (Size) ((first + i) % hdr->capacity) * hdr->record_stride);
		LastlogEntry *new;

		if (e->seqno == 0 || !e->complete)
			continue;

		new = ll_slot(ll_hdr->head);
		memset(new, 0, ll_record_stride);
		memcpy(new, e, LASTLOG_BASE_SIZE + query_len);
		new->username[NAMEDATALEN - 1] = '\0';
		new->remote_host[LASTLOG_HOST_LEN - 1] = '\0';
		((char *) new)[ll_record_stride - 1] = '\0';
		if (query_len > 0)
			new->last_query[query_len - 1] = '\0';
		new->seqno = ++ll_hdr->seqno;

		ll_hdr->head = (ll_hdr->head + 1) % ll_hdr->capacity;
		if (ll_hdr->nused < ll_hdr->capacity)
			ll_hdr->nused++;
	}
	ereport(LOG,
			(errmsg("credcheck: lastlog resized from %u to %u records, %u in use",
					hdr->capacity, ll_hdr->capacity, ll_hdr->nused)));
}

/*
 * Append a marker record (boot/shutdown/crash).  Caller holds the lock
 * exclusively.  Markers are tiny and rare, so we msync them immediately.
 */
static void
lastlog_append_marker(LastlogType type)
{
	LastlogEntry   *e;

	if (!ll_hdr)
		return;

	e = ll_slot(ll_hdr->head);
	memset(e, 0, ll_record_stride);
	e->type = type;
	e->login_time = GetCurrentTimestamp();
	e->pid = (type == LL_BOOT) ? PostmasterPid : 0;
	e->active = false;
	e->seqno = ++ll_hdr->seqno;
	pg_write_barrier();
	e->complete = true;

	ll_hdr->head = (ll_hdr->head + 1) % ll_hdr->capacity;
	if (ll_hdr->nused < ll_hdr->capacity)
		ll_hdr->nused++;

	lastlog_msync(MS_ASYNC);
}

/*
 * Record a successful login in the caller's live-session slot.  Called from
 * the ClientAuthentication hook (status == STATUS_OK).  Also arms the
 * proc_exit callback that will move the session into the history ring.
 */
static void
lastlog_record_login(Port *port)
{
	LastlogActive  *a;

	if (!lastlog_enabled || lastlog == NULL || MyProc == NULL)
		return;

#if PG_VERSION_NUM < 170000
	ll_my_slot = MyProc->pgprocno;
#else
	ll_my_slot = MyProc->vxid.procNumber;
#endif
	if (ll_my_slot < 0 || ll_my_slot >= lastlog->nactive_slots)
	{
		ll_my_slot = -1;
		return;
	}

	a = &lastlog->active[ll_my_slot];

	LWLockAcquire(lastlog->lock, LW_EXCLUSIVE);
	a->in_use = true;
	a->pid = MyProcPid;
	strlcpy(a->username, port->user_name ? port->user_name : "",
			NAMEDATALEN);
	if (port->remote_host && port->remote_host[0] != '\0')
		strlcpy(a->remote_host, port->remote_host, LASTLOG_HOST_LEN);
	else
		strlcpy(a->remote_host, "[local]", LASTLOG_HOST_LEN);
	a->remote_port = (port->remote_port && port->remote_port[0] != '\0')
		? atoi(port->remote_port) : 0;
	a->login_time = GetCurrentTimestamp();
	if (a->last_query)
		a->last_query[0] = '\0';
	LWLockRelease(lastlog->lock);

	/* Ensure the session is flushed to history on backend exit. */
	before_shmem_exit(lastlog_finalize_session, (Datum) 0);
}

/*
 * proc_exit callback: turn this backend's live session into a finalized
 * history record (with logout time / duration), then free the live slot.
 */
static void
lastlog_finalize_session(int code, Datum arg)
{
	LastlogActive  *a;
	LastlogEntry   *e;

	if (!lastlog_enabled || lastlog == NULL || ll_hdr == NULL
		|| ll_my_slot < 0)
		return;

	a = &lastlog->active[ll_my_slot];

	LWLockAcquire(lastlog->lock, LW_EXCLUSIVE);
	if (!a->in_use)
	{
		LWLockRelease(lastlog->lock);
		ll_my_slot = -1;
		return;
	}

	e = ll_slot(ll_hdr->head);
	memset(e, 0, ll_record_stride);
	e->type = LL_USER;
	strlcpy(e->username, a->username, NAMEDATALEN);
	e->pid = a->pid;
	strlcpy(e->remote_host, a->remote_host, LASTLOG_HOST_LEN);
	e->remote_port = a->remote_port;
	e->login_time = a->login_time;
	e->logout_time = GetCurrentTimestamp();
	e->active = false;
	if (lastlog_track_query && a->last_query)
		strlcpy(e->last_query, a->last_query, lastlog_query_size);
	e->seqno = ++ll_hdr->seqno;
	pg_write_barrier();
	e->complete = true;

	ll_hdr->head = (ll_hdr->head + 1) % ll_hdr->capacity;
	if (ll_hdr->nused < ll_hdr->capacity)
		ll_hdr->nused++;

	a->in_use = false;
	LWLockRelease(lastlog->lock);

	ll_my_slot = -1;
}

/*
 * Copy the statement being executed into this backend's live slot. Called for
 * the statements sent by the client only, from ExecutorStart for planned
 * statements and from ProcessUtility for utility statements (issue #87).
 * 'location' and 'len' delimit the statement in a query string holding several
 * of them (-1 / 0 when unknown, as in PlannedStmt). The stored copy is cut at
 * a character boundary and its passwords are masked, as in the server log.
 */
static void
lastlog_track_last_query(const char *query_string, int location, int len)
{
	LastlogActive  *a;
	const char *start;
	char	   *copy;
	int			cliplen;

	if (!lastlog_enabled || !lastlog_track_query || lastlog == NULL
		|| ll_my_slot < 0 || query_string == NULL || lastlog_query_size <= 1)
		return;

	a = &lastlog->active[ll_my_slot];
	if (a->last_query == NULL)
		return;

	/* Extract the current statement of a multi-statement string. */
	start = query_string;
	if (location > 0 && location <= (int) strlen(query_string))
		start = query_string + location;
	else
		location = 0;
	if (len <= 0 || len > (int) strlen(start))
		len = (int) strlen(start);

	/* skip leading white space, as for the logged statement */
	while (len > 0 && isspace((unsigned char) *start))
	{
		start++;
		len--;
	}

	/* keep what fits in the slot without splitting a multibyte character */
	cliplen = pg_mbcliplen(start, len, lastlog_query_size - 1);
	copy = pnstrdup(start, cliplen);

	/* Never keep a password in clear text in pg_lastlog. */
	mask_passwords(copy);

	LWLockAcquire(lastlog->lock, LW_EXCLUSIVE);
	if (a->in_use)
		strlcpy(a->last_query, copy, lastlog_query_size);
	LWLockRelease(lastlog->lock);

	pfree(copy);
}

/* Flush the mmap region to disk. */
static void
lastlog_msync(int flags)
{
#ifndef WIN32
	if (ll_mmap_base != NULL && ll_mmap_size > 0)
		(void) msync(ll_mmap_base, ll_mmap_size, flags);
#endif
}

/*
 * shmem startup hook for lastlog: allocate the anonymous control area, attach
 * the mmap file, and (only in the first process) initialise the header,
 * detect a previous crash and write the boot marker.
 */
static void
lastlog_shmem_startup(void)
{
	bool	found;
	Size	qoff;
	char   *query_area;
	char   *old = NULL;
	int		i;

	if (!lastlog_enabled)
		return;

	/* restart within the postmaster: release the previous mapping */
#ifndef WIN32
	if (ll_mmap_base != NULL && ll_mmap_size > 0)
		(void) munmap(ll_mmap_base, ll_mmap_size);
#endif
	lastlog = NULL;
	ll_mmap_base = NULL;
	ll_hdr = NULL;

	LWLockAcquire(AddinShmemInitLock, LW_EXCLUSIVE);

	lastlog = ShmemInitStruct("credcheck lastlog",
							  lastlog_memsize(), &found);

	if (!found)
	{
		lastlog->lock = &(GetNamedLWLockTranche(LASTLOG_TRANCHE_NAME))->lock;
		lastlog->nactive_slots = MaxBackends;
		MemSet(lastlog->active, 0,
			   mul_size(MaxBackends, sizeof(LastlogActive)));
	}

	/* wire each backend's query buffer into the area following active[] */
	qoff = offsetof(LastlogShared, active)
		+ mul_size(MaxBackends, sizeof(LastlogActive));
	query_area = ((char *) lastlog) + qoff;
	for (i = 0; i < MaxBackends; i++)
		lastlog->active[i].last_query =
			query_area + (Size) i * lastlog_query_size;

	ll_record_stride = MAXALIGN(LASTLOG_BASE_SIZE + (Size) lastlog_query_size);
	if (!found)
		old = lastlog_slurp_resized();

	/* attach the memory-mapped history file (process-local) */
	lastlog_mmap_attach();

	if (!found)
	{
		bool	prev_unclean;

		LWLockAcquire(lastlog->lock, LW_EXCLUSIVE);

		/* fresh / incompatible file -> (re)initialise */
		if (ll_hdr->magic != LASTLOG_FILE_HEADER
			|| ll_hdr->version != LASTLOG_VERSION
			|| ll_hdr->record_stride != ll_record_stride
			|| ll_hdr->capacity != (uint32) lastlog_max)
		{
			lastlog_init_header();
			prev_unclean = false;
			if (old != NULL)
			{
				lastlog_restore(old);
				prev_unclean = !((LastlogFileHeader *) old)->clean_shutdown;
				free(old);
			}
		}
		else
		{
			/* previous run crashed if it never set clean_shutdown */
			prev_unclean = !ll_hdr->clean_shutdown;
			lastlog_check_ring();
		}

		if (prev_unclean)
			lastlog_append_marker(LL_CRASH);

		lastlog_append_marker(LL_BOOT);
		ll_hdr->clean_shutdown = false;     /* cleared until clean exit */
		lastlog_msync(MS_ASYNC);

		LWLockRelease(lastlog->lock);
	}

	LWLockRelease(AddinShmemInitLock);
}

static volatile sig_atomic_t ll_got_sighup = false;

static void
ll_sighup_handler(SIGNAL_ARGS)
{
	int			save_errno = errno;

	ll_got_sighup = true;
	SetLatch(MyLatch);
	errno = save_errno;
}

/*
 * Background worker: periodic msync and, on SIGTERM, the clean-shutdown
 * marker + a final synchronous flush.  This is the reliable place to catch
 * server shutdown (a plain backend's before_shmem_exit is not).
 */
void
lastlog_bgworker_main(Datum main_arg)
{
	pqsignal(SIGTERM, die);
	/* credcheck.lastlog_flush_interval can be changed by a reload */
	pqsignal(SIGHUP, ll_sighup_handler);
	BackgroundWorkerUnblockSignals();

	/* write the clean-shutdown marker when we are asked to stop */
	before_shmem_exit(lastlog_bgworker_shutdown, (Datum) 0);

	/* attach to the already-created shared structures */
	for (;;)
	{
		int		rc;
		long	timeout_ms;

		CHECK_FOR_INTERRUPTS();

		if (ll_got_sighup)
		{
			ll_got_sighup = false;
			ProcessConfigFile(PGC_SIGHUP);
		}

		if (lastlog_flush_interval > 0)
		{
			lastlog_msync(MS_ASYNC);
			timeout_ms = (long) lastlog_flush_interval * 1000L;
		}
		else
			timeout_ms = 60000L;	/* idle wakeup; shutdown flush only */

		rc = WaitLatch(MyLatch,
					   WL_LATCH_SET | WL_TIMEOUT | WL_EXIT_ON_PM_DEATH,
					   timeout_ms, PG_WAIT_EXTENSION);
		ResetLatch(MyLatch);

		if (rc & WL_LATCH_SET)
			CHECK_FOR_INTERRUPTS();		/* die() will longjmp out on SIGTERM */
	}
}

/*
 * proc_exit-time handler for the bgworker: write the clean shutdown marker.
 * Registered via before_shmem_exit so it runs when die() unwinds.
 */
static void
lastlog_bgworker_shutdown(int code, Datum arg)
{
	if (!lastlog_enabled || ll_hdr == NULL)
		return;

	LWLockAcquire(lastlog->lock, LW_EXCLUSIVE);
	lastlog_append_marker(LL_SHUTDOWN);
	ll_hdr->clean_shutdown = true;
	LWLockRelease(lastlog->lock);
	lastlog_msync(MS_SYNC);
}

#define PG_LASTLOG_COLS		10

/*
 * Text of a lastlog record. The sessions of all databases are recorded, their
 * queries are in the encoding of the database they were connected to: replace
 * the characters that are not valid in the current database, or a single query
 * makes the view unusable.
 */
static Datum
ll_text_datum(const char *str)
{
	char	   *copy;

	if (pg_verifymbstr(str, strlen(str), true))
		return CStringGetTextDatum(str);

	copy = pstrdup(str);
	for (char *p = copy; *p; p++)
	{
		if (IS_HIGHBIT_SET(*p))
			*p = '?';
	}
	return CStringGetTextDatum(copy);
}

/*
 * SQL-callable SRF returning the merged view of live sessions (from active[])
 * and the history ring (from the mmap file), newest first.
 */
PG_FUNCTION_INFO_V1(credcheck_lastlog);
Datum
credcheck_lastlog(PG_FUNCTION_ARGS)
{
	ReturnSetInfo  *rsinfo = (ReturnSetInfo *) fcinfo->resultinfo;
	TupleDesc		tupdesc;
	Tuplestorestate *tupstore;
	MemoryContext	per_query_ctx;
	MemoryContext	oldcontext;
	MemoryContext	row_ctx;
	int				i;
	/*
	* The last query of a session can contain any data the application sent,
	* not only passwords. Like pg_password_history.password_hash, show it only
	* to the superusers; the members of pg_read_all_stats get a NULL.
	*/
	bool show_query = superuser();

	if (!lastlog_enabled || lastlog == NULL || ll_hdr == NULL)
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("credcheck.lastlog is disabled")));

	if (rsinfo == NULL || !(rsinfo->allowedModes & SFRM_Materialize))
		ereport(ERROR,
				(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
				 errmsg("set-valued function called in context that cannot accept a set")));

	if (get_call_result_type(fcinfo, NULL, &tupdesc) != TYPEFUNC_COMPOSITE)
		elog(ERROR, "return type must be a row type");

	per_query_ctx = rsinfo->econtext->ecxt_per_query_memory;
	oldcontext = MemoryContextSwitchTo(per_query_ctx);
	tupstore = tuplestore_begin_heap(true, false, work_mem);
	rsinfo->returnMode = SFRM_Materialize;
	rsinfo->setResult = tupstore;
	rsinfo->setDesc = tupdesc;
	MemoryContextSwitchTo(oldcontext);

	/* the memory used by each row is released once it is stored */
	row_ctx = AllocSetContextCreate(CurrentMemoryContext, "credcheck lastlog row",
									ALLOCSET_DEFAULT_SIZES);
	oldcontext = MemoryContextSwitchTo(row_ctx);

	LWLockAcquire(lastlog->lock, LW_SHARED);

	/* live sessions first (still logged in) */
	for (i = 0; i < lastlog->nactive_slots; i++)
	{
		Datum		values[PG_LASTLOG_COLS];
		bool		nulls[PG_LASTLOG_COLS];
		LastlogActive *a = &lastlog->active[i];

		if (!a->in_use)
			continue;

		MemSet(values, 0, sizeof(values));
		MemSet(nulls, 0, sizeof(nulls));

		values[0] = CStringGetTextDatum("user");
		values[1] = ll_text_datum(a->username);
		values[2] = Int32GetDatum(a->pid);
		values[3] = CStringGetTextDatum(a->remote_host);
		values[4] = Int32GetDatum(a->remote_port);
		values[5] = TimestampTzGetDatum(a->login_time);
		nulls[6] = true;		/* logout_time */
		values[7] = DirectFunctionCall2(timestamptz_age,
						TimestampTzGetDatum(GetCurrentTimestamp()),
						TimestampTzGetDatum(a->login_time));
		values[8] = CStringGetTextDatum("still connected");
		if (show_query && lastlog_track_query && a->last_query && a->last_query[0] != '\0')
			values[9] = ll_text_datum(a->last_query);
		else
			nulls[9] = true;

		tuplestore_putvalues(tupstore, tupdesc, values, nulls);
		MemoryContextReset(row_ctx);
	}

	/* then the history ring, newest first */
	if (ll_hdr->nused > 0)
	{
		uint32		n = ll_hdr->nused;
		uint32		idx = (ll_hdr->head + ll_hdr->capacity - 1) % ll_hdr->capacity;
		uint32		k;

		for (k = 0; k < n; k++)
		{
			LastlogEntry *e = ll_slot(idx);
			Datum		values[PG_LASTLOG_COLS];
			bool		nulls[PG_LASTLOG_COLS];
			const char *tname;

			if (e->complete && e->seqno != 0)
			{
				MemSet(values, 0, sizeof(values));
				MemSet(nulls, 0, sizeof(nulls));

				switch (e->type)
				{
					case LL_BOOT:		tname = "boot";		break;
					case LL_SHUTDOWN:	tname = "shutdown";	break;
					case LL_CRASH:		tname = "crash";	break;
					default:			tname = "user";		break;
				}
				values[0] = CStringGetTextDatum(tname);

				if (e->type == LL_USER)
					values[1] = ll_text_datum(e->username);
				else
					nulls[1] = true;

				if (e->pid != 0)
					values[2] = Int32GetDatum(e->pid);
				else
					nulls[2] = true;

				if (e->type == LL_USER)
				{
					values[3] = CStringGetTextDatum(e->remote_host);
					values[4] = Int32GetDatum(e->remote_port);
				}
				else
				{
					nulls[3] = true;
					nulls[4] = true;
				}

				values[5] = TimestampTzGetDatum(e->login_time);

				if (e->logout_time != 0)
				{
					values[6] = TimestampTzGetDatum(e->logout_time);
					values[7] = DirectFunctionCall2(timestamptz_age,
								TimestampTzGetDatum(e->logout_time),
								TimestampTzGetDatum(e->login_time));
				}
				else
				{
					nulls[6] = true;
					nulls[7] = true;
				}

				values[8] = CStringGetTextDatum(
					e->type == LL_USER ? "disconnected" : tname);

				if (show_query && e->type == LL_USER && lastlog_track_query
					&& e->last_query[0] != '\0')
					values[9] = ll_text_datum(e->last_query);
				else
					nulls[9] = true;

				tuplestore_putvalues(tupstore, tupdesc, values, nulls);
				MemoryContextReset(row_ctx);
			}

			idx = (idx + ll_hdr->capacity - 1) % ll_hdr->capacity;
		}
	}

	LWLockRelease(lastlog->lock);

	MemoryContextSwitchTo(oldcontext);
	MemoryContextDelete(row_ctx);

	return (Datum) 0;
}

void
_PG_init(void)
{
	/* Defined GUCs */
	username_guc();
	password_guc();

	if (process_shared_preload_libraries_in_progress)
	{
		DefineCustomIntVariable("credcheck.history_max_size",
					gettext_noop("maximum of entries in the password history"), NULL,
					&pgph_max, 65535, 1, (INT_MAX / 1024), PGC_POSTMASTER, 0,
					NULL, NULL, NULL);

		DefineCustomIntVariable("credcheck.auth_failure_cache_size",
					gettext_noop("maximum of entries in the auth failure cache"), NULL,
					&pgaf_max, 1024, 1, (INT_MAX / 1024), PGC_POSTMASTER, 0,
					NULL, NULL, NULL);

		DefineCustomBoolVariable("credcheck.lastlog",
					gettext_noop("enable the last-login history (utmp-like)"), NULL,
					&lastlog_enabled, false, PGC_POSTMASTER, 0,
					NULL, NULL, NULL);

		DefineCustomIntVariable("credcheck.lastlog_max",
					gettext_noop("number of records kept in the lastlog history ring"),
					gettext_noop("Sizes the memory-mapped history file. Should be >= max_connections."),
					&lastlog_max, 1024, 16, (INT_MAX / 4096), PGC_POSTMASTER, 0,
					NULL, NULL, NULL);

		DefineCustomIntVariable("credcheck.lastlog_query_size",
					gettext_noop("maximum length stored for the last SQL query in lastlog"),
					NULL, &lastlog_query_size, 1024, 0, (1024 * 1024), PGC_POSTMASTER, 0,
					NULL, NULL, NULL);

		DefineCustomBoolVariable("credcheck.lastlog_track_query",
					gettext_noop("store the last executed SQL query in lastlog"), NULL,
					&lastlog_track_query, false, PGC_SIGHUP, 0,
					NULL, NULL, NULL);

		DefineCustomIntVariable("credcheck.lastlog_flush_interval",
					gettext_noop("seconds between lastlog msync flushes (0 = at shutdown only)"),
					NULL, &lastlog_flush_interval, 0, 0, 86400, PGC_SIGHUP,
					GUC_UNIT_S, NULL, NULL, NULL);

		/* Register the lastlog flush/shutdown background worker. */
		if (lastlog_enabled)
		{
			BackgroundWorker	worker;

			MemSet(&worker, 0, sizeof(BackgroundWorker));
			worker.bgw_flags = BGWORKER_SHMEM_ACCESS;
			worker.bgw_start_time = BgWorkerStart_PostmasterStart;
			worker.bgw_restart_time = 5;
			snprintf(worker.bgw_library_name, BGW_MAXLEN, "credcheck");
			snprintf(worker.bgw_function_name, BGW_MAXLEN, "lastlog_bgworker_main");
			snprintf(worker.bgw_name, BGW_MAXLEN, "credcheck lastlog flusher");
			snprintf(worker.bgw_type, BGW_MAXLEN, "credcheck lastlog");
			worker.bgw_main_arg = (Datum) 0;
			worker.bgw_notify_pid = 0;
			RegisterBackgroundWorker(&worker);
		}

#if PG_VERSION_NUM >= 150000
		/* Register custom WAL rmgr that replicates the password history. */
		RegisterCustomRmgr(RM_CREDCHECK_ID, &credcheck_rmgr);
#endif
	}

	DefineCustomBoolVariable("credcheck.no_password_logging",
				gettext_noop("mask the password literal (PASSWORD '...') in statements"
					"written to the server log"),
				NULL, &no_password_logging, true, PGC_SUSET, 0,
				NULL, NULL, NULL);

	DefineCustomIntVariable("credcheck.max_auth_failure",
				gettext_noop("maximum number of authentication failure before"
				" the user loggin account be invalidated"), NULL,
				&fail_max, 0, 0, 64, PGC_SUSET, 0,
				NULL, NULL, NULL);

	DefineCustomBoolVariable("credcheck.reset_superuser",
				gettext_noop("restore superuser acces when he have been banned."),
				NULL, &reset_superuser, false, PGC_SIGHUP, 0,
				NULL, NULL, NULL);

	DefineCustomBoolVariable("credcheck.encrypted_password_allowed",
				gettext_noop("allow encrypted password to be used or throw an error"),
				NULL, &encrypted_password_allowed, false, PGC_SUSET, 0,
				NULL, NULL, NULL);

	DefineCustomStringVariable(
				"credcheck.whitelist",
				gettext_noop("comma separated list of username to exclude from password policy check"), NULL,
				&username_whitelist, "", PGC_SUSET, 0, check_whitelist, NULL, NULL);

	DefineCustomIntVariable("credcheck.auth_delay_ms",
				"Milliseconds to delay before reporting authentication failure",
				NULL,
				&auth_delay_milliseconds,
				0,
				0, INT_MAX / 1000,
				PGC_SIGHUP,
				GUC_UNIT_MS,
				NULL,
				NULL,
				NULL);

	DefineCustomStringVariable(
				"credcheck.whitelist_auth_failure",
				gettext_noop("comma separated list of username to exclude from max authentication failure check"), NULL,
				&max_auth_whitelist, "", PGC_SUSET, 0, check_whitelist, NULL, NULL);

	DefineCustomStringVariable(
				"credcheck.whitelist_password_valid",
				gettext_noop("comma separated list of username to exclude from the"
				" VALID UNTIL policy (password_valid_until, password_valid_min and"
				" password_valid_max), other password checks still apply"), NULL,
				&password_valid_whitelist, "", PGC_SUSET, 0, check_whitelist, NULL, NULL);

	DefineCustomStringVariable(
				"credcheck.login_denied_hours",
				gettext_noop("comma separated list of HH:MM-HH:MM time ranges"
				" during which logins are refused"), NULL,
				&login_denied_hours, "", PGC_SIGHUP, 0,
				check_login_denied_hours, assign_login_denied_hours, NULL);

	DefineCustomStringVariable(
				"credcheck.login_denied_days",
				gettext_noop("comma separated list of week days (mon..sun, ranges"
				" like mon-fri allowed) during which logins are refused"), NULL,
				&login_denied_days, "", PGC_SIGHUP, 0,
				check_login_denied_days, assign_login_denied_days, NULL);

	DefineCustomStringVariable(
				"credcheck.whitelist_login_time",
				gettext_noop("comma separated list of username to exclude from"
				" the login time restrictions"), NULL,
				&login_time_whitelist, "", PGC_SIGHUP, 0, check_whitelist, NULL, NULL);

#if PG_VERSION_NUM < 150000
	EmitWarningsOnPlaceholders("credcheck");
	EmitWarningsOnPlaceholders("credcheck_internal");

	/*
	 * Request additional shared resources.  (These are no-ops if we're not in
	 * the postmaster process.)  We'll allocate or attach to the shared
	 * resources in pgph_shmem_startup().
	 */
	RequestAddinShmemSpace(pgph_memsize());
	RequestNamedLWLockTranche(PGPH_TRANCHE_NAME, 1);
	RequestAddinShmemSpace(pgaf_memsize());
	RequestNamedLWLockTranche(PGAF_TRANCHE_NAME, 1);
	if (lastlog_enabled)
	{
		RequestAddinShmemSpace(lastlog_memsize());
		RequestNamedLWLockTranche(LASTLOG_TRANCHE_NAME, 1);
	}
#else
	MarkGUCPrefixReserved("credcheck");
	MarkGUCPrefixReserved("credcheck_internal");

#endif

	/* Install hooks */
	prev_ProcessUtility = ProcessUtility_hook;
	ProcessUtility_hook = cc_ProcessUtility;

#if PG_VERSION_NUM >= 120000
	/* apply or discard the password history changes at transaction end */
	RegisterXactCallback(ph_xact_callback, NULL);
	RegisterSubXactCallback(ph_subxact_callback, NULL);
#endif
	/* lift a forced password change when the change is committed */
	RegisterXactCallback(fc_xact_callback, NULL);
	RegisterSubXactCallback(fc_subxact_callback, NULL);
	prev_check_password_hook = check_password_hook;
	check_password_hook = check_password;
#if PG_VERSION_NUM >= 150000
	prev_shmem_request_hook = shmem_request_hook;
	shmem_request_hook = pghist_shmem_request;
#endif
	prev_shmem_startup_hook = shmem_startup_hook;
	shmem_startup_hook = pghist_shmem_startup;

	prev_log_hook = emit_log_hook;
	emit_log_hook = fix_log;

	prev_ClientAuthentication = ClientAuthentication_hook;
	ClientAuthentication_hook = credcheck_max_auth_failure;

	prev_ExecutorStart = ExecutorStart_hook;
	ExecutorStart_hook = cc_ExecutorStart;

	prev_object_access_hook = object_access_hook;
	object_access_hook = cc_object_access;
}

void
_PG_fini(void)
{
	/* Uninstall hooks */
	check_password_hook = prev_check_password_hook;
	ProcessUtility_hook = prev_ProcessUtility;
	emit_log_hook = prev_log_hook;
#if PG_VERSION_NUM >= 120000
	UnregisterXactCallback(ph_xact_callback, NULL);
	UnregisterSubXactCallback(ph_subxact_callback, NULL);
#endif
#if PG_VERSION_NUM >= 150000
	shmem_request_hook = prev_shmem_request_hook;
#endif
	shmem_startup_hook = prev_shmem_startup_hook;
	ClientAuthentication_hook = prev_ClientAuthentication;
	object_access_hook = prev_object_access_hook;
}

/*
 * When a role must change its password first, we only want to allow the
 * password change itself (ALTER ROLE, handled by the caller) plus the handful
 * of harmless session/transaction-control statements that clients and
 * connection poolers unavoidably issue while establishing a session:
 *
 *   - SET / RESET		(T_VariableSetStmt)   e.g. pgbouncer's
 *						     varcache_apply, and the
 *						     "SET extra_float_digits",
 *						     "SET application_name",
 *						     "SET client_encoding"
 *						     that libpq/JDBC/psql send
 *						     at connection time
 *   - SHOW		      (T_VariableShowStmt)  incl. the
 *						     "show password_encryption"
 *						     issued by \password
 *   - BEGIN/COMMIT/ROLLBACK/... (T_TransactionStmt)
 *   - DISCARD [ALL]	     (T_DiscardStmt)	pgbouncer server_reset_query
 *
 * None of these can read or write data or escalate privileges, and actual
 * data access remains blocked in the ExecutorStart hook. Rejecting them here
 * broke session setup through pgbouncer: the error is raised during the
 * pooler's internal varcache_apply / setup phase, so pgbouncer closes the
 * server connection and only logs "varcache_apply failed: ... you must change
 * your password first." -- the client never receives it and just sees a failed
 * connection. Letting these through lets the session establish, after which the
 * user's first real query is blocked with an error that does reach them.
 */
static bool
is_force_change_allowed_stmt(Node *parsetree)
{
	switch (nodeTag(parsetree))
	{
		case T_VariableSetStmt:
		{
			VariableSetStmt *setstmt = (VariableSetStmt *) parsetree;

			/*
			 * Defense in depth: never let a forced session turn the flag off
			 * with SET. Only a superuser could (the GUC is SUSET), but keep
			 * the invariant explicit regardless.
			 */
			if (setstmt->name != NULL &&
				pg_strcasecmp(setstmt->name,
							  "credcheck_internal.force_change_password") == 0)
				return false;
			return true;
		}
		case T_VariableShowStmt:
		case T_TransactionStmt:
		case T_DiscardStmt:
			return true;
		default:
			return false;
	}
}

/*
 * Execute the utility statement. ll_utility_depth tells cc_ExecutorStart()
 * that a plan comes from a utility statement (EXPLAIN ANALYZE, CREATE TABLE
 * AS, ...) already recorded in lastlog, so that it does not overwrite it.
 */
static void
cc_run_utility(PEL_PROCESSUTILITY_PROTO)
{
	ll_utility_depth++;
	PG_TRY();
	{
		if (prev_ProcessUtility)
			prev_ProcessUtility(PEL_PROCESSUTILITY_ARGS);
		else
			standard_ProcessUtility(PEL_PROCESSUTILITY_ARGS);
	}
	PG_CATCH();
	{
		ll_utility_depth--;
		PG_RE_THROW();
	}
	PG_END_TRY();
	ll_utility_depth--;
}

/* Return true if the ALTER ROLE statement sets or removes the password. */
static bool
alter_role_has_password(AlterRoleStmt *stmt)
{
	ListCell   *option;

	foreach(option, stmt->options)
	{
		DefElem    *defel = (DefElem *) lfirst(option);

		if (strcmp(defel->defname, "password") == 0)
			return true;
	}
	return false;
}

/* Return true if 'password' is the password currently stored for the role. */
static bool
is_current_password(const char *rolename, const char *password)
{
	HeapTuple	tuple;
	Datum		datum;
	bool		isnull;
	bool		same = false;

	tuple = SearchSysCache1(AUTHNAME, CStringGetDatum(rolename));
	if (!HeapTupleIsValid(tuple))
		return false;

	datum = SysCacheGetAttr(AUTHNAME, tuple, Anum_pg_authid_rolpassword, &isnull);
	if (!isnull)
	{
		char	   *shadow = TextDatumGetCString(datum);
#if PG_VERSION_NUM >= 150000
		const char *logdetail = NULL;
#else
		char	   *logdetail = NULL;
#endif

		if (get_password_type(password) != PASSWORD_TYPE_PLAINTEXT)
			same = (strcmp(shadow, password) == 0);
		else
			same = (plain_crypt_verify(rolename, shadow, password,
									   &logdetail) == STATUS_OK);
		pfree(shadow);
	}
	ReleaseSysCache(tuple);

	return same;
}

static void
cc_ProcessUtility(PEL_PROCESSUTILITY_PROTO)
{
	char load_roleid[NAMEDATALEN] = {0};
	Oid roleid = InvalidOid;
	bool use_superuser_priv = false;
	Oid     save_userid;
	int     save_sec_context;

	/*
	 * Changes to the password history are only queued once the statement has
	 * succeeded, otherwise a statement rejected by PostgreSQL (permission
	 * denied, role already exists, ...) could still alter them (issue #93).
	 * They are applied when the transaction commits.
	 */
	char	   *hist_save_user = NULL;
	char	   *hist_save_password = NULL;
	Oid			hist_save_target = InvalidOid;	/* unknown for CREATE ROLE */
	Node	   *role_change = NULL;	/* RENAME or DROP ROLE statement */
	List	   *drop_oids = NIL;	/* OID of the roles to drop */
	/* a password change is never forced in a background worker */
	bool		force_change = force_change_password && MyProcPort != NULL;
	/* Same for lifting a forced password change (issue #90). */
	Oid			force_reset_roleid = InvalidOid;

	elog(DEBUG1, "Start cc_ProcessUtility()");

	/*
	 * The statement is parsed at this point, its text can be masked in place
	 * so that the modules keeping it, pg_stat_statements for example, do not
	 * get the password. The log hook cannot do it, see fix_log().
	 */
	if (no_password_logging && context == PROCESS_UTILITY_TOPLEVEL &&
		query_has_password(queryString))
		mask_passwords((char *) queryString);

	/*
	 * The text of a statement executed by a function or a DO block can be a
	 * constant or be reused: give a masked copy to the next modules. Not for
	 * the scripts of extensions, that are given as a whole for each statement.
	 */
	if (no_password_logging && context != PROCESS_UTILITY_TOPLEVEL &&
		!creating_extension && query_has_password(queryString))
	{
		char	   *masked = pstrdup(queryString);

		mask_passwords(masked);
		queryString = masked;
	}

	/*
	 * Remember the last executed statement for the lastlog view: utility
	 * statements do not go through ExecutorStart (issue #87).
	 */
	if (context == PROCESS_UTILITY_TOPLEVEL)
		lastlog_track_last_query(queryString, pstmt->stmt_location,
								 pstmt->stmt_len);

	/*
	 * In an aborted transaction block the only statements that get here are
	 * the ones ending the transaction or rolling back to a savepoint. There
	 * is nothing to check for them and the catalogs must not be accessed.
	 */
	if (IsAbortedTransactionBlockState())
	{
		cc_run_utility(PEL_PROCESSUTILITY_ARGS);
		return;
	}

	/* If real user session and top level (not SPI re-enter, etc) */
	if (IN_USER_SESSION &&
			(context == PROCESS_UTILITY_TOPLEVEL || context == PROCESS_UTILITY_QUERY)
	   )
	{
		Node *parsetree = pstmt->utilityStmt;
		char	   *login_user;

		/*
		 * The checks below modify CREATE ROLE and ALTER ROLE statements: a
		 * VALID UNTIL option can be added and the role specification
		 * rewritten. The statement can belong to a cached plan, as in a
		 * PL/pgSQL function or a prepared statement, and must not be changed
		 * with data that only lives for this execution. Work on a copy.
		 */
		if (IsA(parsetree, CreateRoleStmt) || IsA(parsetree, AlterRoleStmt))
		{
			pstmt = copyObject(pstmt);
			parsetree = pstmt->utilityStmt;
		}

		/*
		 * Look at the statement before it is executed: after a ROLLBACK, for
		 * example, its memory can be released.
		 */
		if (IsA(parsetree, RenameStmt) || IsA(parsetree, DropRoleStmt))
			role_change = parsetree;
		if (IsA(parsetree, DropRoleStmt))
		{
			ListCell   *item;

			foreach(item, ((DropRoleStmt *) parsetree)->roles)
			{
				RoleSpec   *rolspec = lfirst(item);

				drop_oids = lappend_oid(drop_oids, rolspec->rolename ?
										get_role_oid(rolspec->rolename, true) :
										InvalidOid);
			}
		}

		/*
		 * no check at all if the user is superuser
		 * and superuser_nocheck is enabled
		 */
		if (superuser() && superuser_nocheck)
		{
			bool		save_nocheck = nocheck_running;

			nocheck_running = (IsA(parsetree, CreateRoleStmt) ||
							   IsA(parsetree, AlterRoleStmt));
			PG_TRY();
			{
				cc_run_utility(PEL_PROCESSUTILITY_ARGS);
			}
			PG_CATCH();
			{
				nocheck_running = save_nocheck;
				PG_RE_THROW();
			}
			PG_END_TRY();
			nocheck_running = save_nocheck;

#if PG_VERSION_NUM >= 120000
			/* the password history must follow the role in all cases */
			if (role_change != NULL)
				ph_queue_role_change(role_change, drop_oids);
#endif
			return;
		}

		login_user = (MyProcPort != NULL) ? MyProcPort->user_name :
			GetUserNameFromId(GetSessionUserId(), true);
		if (login_user == NULL || !is_in_whitelist(login_user, username_whitelist))
		{
			/*
			 * When disallow_change_password is enable we return
			 * an error to any usertrying to change his password.
			 */
			if (nodeTag(parsetree) == T_AlterRoleStmt && disallow_change_password
				&& alter_role_has_password((AlterRoleStmt *) parsetree))
				ereport(ERROR,
						(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
							errmsg(gettext_noop("you are not allowed to change password."))));

			/*
			 * When first login we don't allow anything else than the password
			 * change (ALTER ROLE) and the harmless session/transaction-control
			 * statements that drivers and poolers must issue to set up a
			 * session (see is_force_change_allowed_stmt). The \password command
			 * issues "show password_encryption" before prompting, which is now
			 * covered by the T_VariableShowStmt case. \password itself is
			 * rejected anyway because it sends an encrypted password.
			 */
			if (nodeTag(parsetree) != T_AlterRoleStmt && force_change
				&& !is_force_change_allowed_stmt(parsetree))
				ereport(ERROR,
						(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
							errmsg(gettext_noop("you must change your password first."))));

			/*
			 * The only ALTER ROLE allowed while a password change is forced
			 * is a password change of the session's own role: changing the
			 * password of another role must not lift the restriction. The
			 * role to compare with is the one that logged in, not the
			 * current role that SET ROLE can change.
			 */
			if (nodeTag(parsetree) == T_AlterRoleStmt && force_change)
			{
				AlterRoleStmt *astmt = (AlterRoleStmt *) parsetree;

				if (!alter_role_has_password(astmt)
					|| get_rolespec_oid(astmt->role, true) != GetAuthenticatedUserId())
					ereport(ERROR,
							(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
								errmsg(gettext_noop("you must change your password first."))));
			}
		}

		switch (nodeTag(parsetree))
		{
			/* Intercept ALTER USER .. RENAME statements */
			case T_RenameStmt:
			{
				RenameStmt *stmt = (RenameStmt *)parsetree;

				/* We only take care of user renaming */
				if (stmt->renameType == OBJECT_ROLE && stmt->newname != NULL)
				{
					if (is_in_whitelist(stmt->newname, username_whitelist) || is_in_whitelist(stmt->subname, username_whitelist))
						break;
				
					/* check the validity of the username */
					username_check(stmt->newname, NULL);
				}
				break;
			}

			case T_AlterRoleStmt:
			{
				AlterRoleStmt *stmt = (AlterRoleStmt *)parsetree;
				ListCell      *option;
				bool	   has_other_option = false;
				bool	   skip_valid_policy = false;
				DefElem    *dvalidUntil = NULL;
				DefElem    *dpassword = NULL;

				/*
				 * Protect against attacks via ALTER ROLE current_role.
				 *
				 * The current user may later be switched to
				 * BOOTSTRAP_SUPERUSERID, so we must ensure we do not
				 * accidentally change the bootstrap superuser's password.
				 * It is achived by making sure that roletype is always set to
				 * ROLESPEC_CSTRING.
				 */
				if (stmt->role->roletype != ROLESPEC_CSTRING)
				{
					stmt->role->rolename = get_rolespec_name(stmt->role);
					stmt->role->roletype = ROLESPEC_CSTRING;
				}

				/* verify if the user in whitelisted or not */
				if (is_in_whitelist(stmt->role->rolename, username_whitelist))
					break;

				/*
				 * pg_upgrade restores rolvaliduntil as catalog data, so binary
				 * upgrade behaves as if the VALID UNTIL policy GUCs were 0. Roles
				 * listed in credcheck.whitelist_password_valid are exempted from
				 * the VALID UNTIL policy too (issue #96).
				 */
				skip_valid_policy = IsBinaryUpgrade ||
					is_in_whitelist(stmt->role->rolename, password_valid_whitelist);

				/* Extract options from the statement node tree */
				foreach(option, stmt->options)
				{
					DefElem    *defel = (DefElem *) lfirst(option);

					if (strcmp(defel->defname, "password") == 0)
					{
						dpassword = defel;
					}
					else if (strcmp(defel->defname, "validUntil") == 0)
					{
						dvalidUntil = defel;
					}
					else
					{
						/* any other role option (SUPERUSER, CREATEROLE, ...) */
						has_other_option = true;
					}
				}

				/*
				 * PASSWORD NULL removes the password, this is not the
				 * password change that is expected.
				 */
				if ((dpassword == NULL || dpassword->arg == NULL) && force_change)
						ereport(ERROR,
							(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
								errmsg(gettext_noop("you must change your password first."))));

				/*
				 * Only one change per transaction, or the initial password could
				 * be set back before the commit.
				 */
				if (force_change && fc_lift_nestlevel > 0)
						ereport(ERROR,
							(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
								errmsg(gettext_noop("the password has already been changed in this transaction."))));

				/* Setting the same password again is not a change either. */
				if (force_change &&
					is_current_password(stmt->role->rolename, strVal(dpassword->arg)))
						ereport(ERROR,
							(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
								errmsg(gettext_noop("the new password must be different from the current one."))));

#if PG_VERSION_NUM >= 120000
				/* check the password set */
				if (dpassword && dpassword->arg)
				{
					Oid		target = get_role_oid(stmt->role->rolename, true);

					/*
					 * Serialize the password changes of a role until the end
					 * of the transaction, so that the reuse check of a
					 * concurrent change sees this one once it is committed.
					 * This does not conflict with the AccessShareLock taken
					 * when a dependency on the role is recorded.
					 */
					if (OidIsValid(target))
						LockSharedObject(AuthIdRelationId, target, 0,
										 ShareUpdateExclusiveLock);

					/* checked and saved into the history on success */
					hist_save_user = pstrdup(stmt->role->rolename);
					hist_save_password = pstrdup(strVal(dpassword->arg));
					hist_save_target = target;
				}
#endif
				/*
				 * when the user change his password, automatically set the valid until
				 * date to now() + password_valid_until days if password_valid_until is set.
				 * Any other ALTER ROLE must not touch it, or an expired password would
				 * become valid again. Skipped during binary upgrade and for roles in
				 * credcheck.whitelist_password_valid.
				 */
				if (!dvalidUntil && dpassword != NULL && dpassword->arg != NULL
					&& password_valid_until > 0 && !skip_valid_policy)
				{
					Timestamp dt_now = GetCurrentTimestamp();
					struct pg_tm tt, *tm = &tt;
					fsec_t	  fsec;
					int	     julian;
					char	    *validuntil;
					int	     tz;

					if (timestamp2tm(dt_now, &tz, tm, &fsec, NULL, session_timezone) != 0)
						ereport(ERROR,
								(errcode(ERRCODE_DATETIME_VALUE_OUT_OF_RANGE),
								 errmsg("timestamp out of range")));

					/*
					 * Add credcheck.password_valid_until days by converting to and from Julian.
					 */
					julian = date2j(tm->tm_year, tm->tm_mon, tm->tm_mday);
					if (pg_add_s32_overflow(julian, password_valid_until+1, &julian) ||
						julian < 0)
						ereport(ERROR,
								(errcode(ERRCODE_DATETIME_VALUE_OUT_OF_RANGE),
								 errmsg("timestamp out of range")));
					j2date(julian, &tm->tm_year, &tm->tm_mon, &tm->tm_mday);
					validuntil = psprintf("%d-%d-%d", tm->tm_year, tm->tm_mon, tm->tm_mday);
					dvalidUntil = makeDefElem("validUntil", (Node *) makeString(validuntil), -1);
					((AlterRoleStmt *)parsetree)->options = lappend(((AlterRoleStmt *)parsetree)->options, dvalidUntil);
					/*
					 * As we modify the VALID UNTIL clause it will generate an error message
					 * when the user changes his password:
					 * 	Only roles with the CREATEROLE attribute and the ADMIN option
					 * 	on role "..." may alter this role.
					 * force use of the superuser privilege to modify the password user.
					 * Restrict this elevation to a pure password change on the caller's
					 * own role, otherwise privileged options (SUPERUSER, CREATEROLE, ...)
					 * would run as the bootstrap superuser.
					 */
					if (!superuser() && !has_other_option
						&& get_rolespec_oid(stmt->role, false) == GetUserId())
						use_superuser_priv = true;
				}

				/* when a valid until date is set check that it is > to password_valid_until */
				if (dvalidUntil && dvalidUntil->arg && password_valid_until > 0 && !skip_valid_policy)
				{
					int valid_until = check_valid_until(strVal(dvalidUntil->arg));
					if (valid_until < password_valid_until)
						ereport(ERROR,
							(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
								errmsg(gettext_noop("the VALID UNTIL option must have a date older than %d days"), password_valid_until)));
				}
				/* check that the valid until date is not under the limit of days */
				if (dvalidUntil && dvalidUntil->arg && !skip_valid_policy)
				{
					int valid_max = check_valid_until(strVal(dvalidUntil->arg));
					if (password_valid_until > 0 && valid_max < password_valid_until)
						ereport(ERROR,
							(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
								errmsg(gettext_noop("the VALID UNTIL option must have a date beyond %d days"), password_valid_until)));
					if (password_valid_max > 0 && valid_max > password_valid_max)
						ereport(ERROR,
							(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
								errmsg(gettext_noop("the VALID UNTIL option must NOT have a date beyond %d days"), password_valid_max)));
				}

				/* Own password changed: lift the restriction on success */
				if (force_change && dpassword != NULL)
					force_reset_roleid = get_role_oid(stmt->role->rolename, true);

				break;
			}

			case T_CreateRoleStmt:
			{
				CreateRoleStmt *stmt = (CreateRoleStmt *)parsetree;
				ListCell	*option;
				int	     valid_until = 0;
				int	     valid_max = 0;
				bool	    has_valid_until = false; 
				/*
				 * At role creation credcheck.password_valid_min, when set,
				 * takes precedence over credcheck.password_valid_until. This
				 * lets a DBA force a short VALID UNTIL window on brand new
				 * roles (so users must change their password quickly) while
				 * keeping a longer password_valid_until window for existing
				 * roles that change their password (see issue #77).
				 * pg_upgrade restores rolvaliduntil as catalog data, so binary
				 * upgrade behaves as if the VALID UNTIL policy GUCs were 0. Roles
				 * listed in credcheck.whitelist_password_valid are exempted from
				 * the VALID UNTIL policy too (issue #96).
				 */
				bool	    skip_valid_policy = IsBinaryUpgrade ||
										is_in_whitelist(stmt->role, password_valid_whitelist);
				int	     create_valid = skip_valid_policy ? 0 :
										(password_valid_min > 0) ?
										password_valid_min : password_valid_until;
				int	     max_valid = skip_valid_policy ? 0 : password_valid_max;
				DefElem    *dpassword = NULL;
				DefElem    *dvalidUntil = NULL;

				if (is_in_whitelist(stmt->role, username_whitelist))
					break;

				/* check the validity of the username */
				username_check(stmt->role, NULL);

				/* Extract options from the statement node tree */
				foreach(option, stmt->options)
				{
					DefElem    *defel = (DefElem *) lfirst(option);

					if (strcmp(defel->defname, "password") == 0)
					{
						dpassword = defel;
					}
					else if (strcmp(defel->defname, "validUntil") == 0)
					{
						dvalidUntil = defel;
					}
				}
#if PG_VERSION_NUM >= 120000
				if (dpassword && dpassword->arg)
				{
					/* checked and saved into the history on success */
					hist_save_user = pstrdup(stmt->role);
					hist_save_password = pstrdup(strVal(dpassword->arg));
				}
#endif
				/*
				 * At user creation automatically set the valid until date to
				 * now() + create_valid days if a create-time window is set
				 * (credcheck.password_valid_min, falling back to
				 * credcheck.password_valid_until).
				 */
				if (!dvalidUntil && create_valid > 0)
				{
					Timestamp dt_now = GetCurrentTimestamp();
					struct pg_tm tt, *tm = &tt;
					fsec_t	  fsec;
					int	     julian;
					char	    *validuntil;
					int	     tz;

					if (timestamp2tm(dt_now, &tz, tm, &fsec, NULL, session_timezone) != 0)
						ereport(ERROR,
								(errcode(ERRCODE_DATETIME_VALUE_OUT_OF_RANGE),
								 errmsg("timestamp out of range")));

					/*
					 * Add credcheck.password_valid_until days by converting to and from Julian.
					 */
					julian = date2j(tm->tm_year, tm->tm_mon, tm->tm_mday);
					if (pg_add_s32_overflow(julian, create_valid+1, &julian) ||
						julian < 0)
						ereport(ERROR,
								(errcode(ERRCODE_DATETIME_VALUE_OUT_OF_RANGE),
								 errmsg("timestamp out of range")));
					j2date(julian, &tm->tm_year, &tm->tm_mon, &tm->tm_mday);
					validuntil = psprintf("%d-%d-%d", tm->tm_year, tm->tm_mon, tm->tm_mday);
					dvalidUntil = makeDefElem("validUntil", (Node *) makeString(validuntil), 1);
					((CreateRoleStmt *)parsetree)->options = lappend(((CreateRoleStmt *)parsetree)->options, dvalidUntil);
				}

				if (dvalidUntil && dvalidUntil->arg && create_valid > 0)
				{
					valid_until = check_valid_until(strVal(dvalidUntil->arg));
					has_valid_until = true;
				}
				if (dvalidUntil && dvalidUntil->arg && max_valid > 0)
				{
					valid_max = check_valid_until(strVal(dvalidUntil->arg));
					has_valid_until = true;
				}

				/* check that a VALID UNTIL option is present */
				if ( !has_valid_until && (create_valid > 0 || max_valid > 0) )
					ereport(ERROR,
						(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
							errmsg(gettext_noop("require a VALID UNTIL option"))));

				/* check that a minimum number of days for password validity is defined */
				if (create_valid > 0 && valid_until < create_valid)
					ereport(ERROR,
						(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
							errmsg(gettext_noop("require a VALID UNTIL option with a date older than %d days"), create_valid)));

				/* check that we do not exceed the number of days for password validity */
				if (max_valid > 0 && valid_max > max_valid)
					ereport(ERROR,
						(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
							errmsg(gettext_noop("require a VALID UNTIL option with a date NOT beyond %d days"), max_valid)));

				strcpy(load_roleid, stmt->role);

				break;
			}

			default:
				break;
		}
	}

	/* The password change must be done using SU privilege */
	if (use_superuser_priv)
	{
		/* Get current user's Oid and security context */
		GetUserIdAndSecContext(&save_userid, &save_sec_context);
		/* Become superuser */
		SetUserIdAndSecContext(BOOTSTRAP_SUPERUSERID, save_sec_context
							| SECURITY_LOCAL_USERID_CHANGE
							| SECURITY_RESTRICTED_OPERATION);
	}

	cc_run_utility(PEL_PROCESSUTILITY_ARGS);

	/* Restore user's privileges */
	if (use_superuser_priv)
		SetUserIdAndSecContext(save_userid, save_sec_context);

	/*
	 * The statement succeeded, queue the history changes: they are applied
	 * when the transaction commits.
	 */
#if PG_VERSION_NUM >= 120000
	/*
	 * The reuse policy is only checked now that PostgreSQL has accepted the
	 * statement, the error cancels it. Before, a user without privilege on the
	 * role was able to find its password: the reuse error was raised when the
	 * password was in the history and "permission denied" when it was not.
	 */
	if (hist_save_user != NULL &&
		check_password_reuse(hist_save_user, hist_save_target, hist_save_password))
	{
		/*
		 * Hash the password with the OID of the role, which exists now even
		 * for CREATE ROLE, and only keep the hash.
		 */
		Oid			saved_roleid = get_role_oid(hist_save_user, true);

		if (OidIsValid(saved_roleid))
		{
			char	   *hash = ph_password_hash(hist_save_password, saved_roleid);

			ph_queue(PH_OP_SAVE, hist_save_user, NULL, hash);
			pfree(hash);
		}
		memset(hist_save_password, 0, strlen(hist_save_password));
		pfree(hist_save_password);
	}
	/* rename or remove the roles in the history once it is done */
	if (role_change != NULL)
		ph_queue_role_change(role_change, drop_oids);
#endif
	if (force_reset_roleid != InvalidOid)
	{
		/* RESET the role setting, valuestr = NULL */
		set_force_change_password(InvalidOid, force_reset_roleid, NULL);

		/*
		 * The flag of this session is only cleared when the transaction
		 * commits: until then the password is not changed and the session
		 * must not be able to do anything else, it could roll back after.
		 */
		if (fc_lift_nestlevel == 0)
			fc_lift_nestlevel = GetCurrentTransactionNestLevel();
	}

	/*
	 * Same contexts as the checks above: a role created from a DO block or a
	 * function must change its password at first login too.
	 */
	if (IN_USER_SESSION &&
		(context == PROCESS_UTILITY_TOPLEVEL || context == PROCESS_UTILITY_QUERY))
	{
		if (load_roleid[0] != '\0')
			roleid = get_role_oid(load_roleid, true);

		/* set force change password option if password_change_first_login is set */
		if (password_change_first_login && roleid != InvalidOid)
			set_force_change_password(InvalidOid, roleid, "true");
	}

	elog(DEBUG1, "End cc_ProcessUtility()");
}

#if PG_VERSION_NUM >= 120000
#if PG_VERSION_NUM >= 140000
char *
str_to_sha256(const char *password, const char *salt)
{
	int	  password_len = strlen(password);
	int	  saltlen = strlen(salt);
	uint8	checksumbuf[PG_SHA256_DIGEST_LENGTH];
	char	*result = palloc0(sizeof (char) * PG_SHA256_DIGEST_STRING_LENGTH);
	pg_hmac_ctx *hmac_ctx = pg_hmac_create(PG_SHA256);

	if (hmac_ctx == NULL)
	{
		pfree(result);
		elog(ERROR, gettext_noop("credcheck could not initialize checksum context"));
	}

	if (pg_hmac_init(hmac_ctx, (uint8 *) password, password_len) < 0 ||
			pg_hmac_update(hmac_ctx, (uint8 *) salt, saltlen) < 0 ||
			pg_hmac_final(hmac_ctx, checksumbuf, sizeof(checksumbuf)) < 0)
	{
		pfree(result);
		pg_hmac_free(hmac_ctx);
		elog(ERROR, gettext_noop("credcheck could not initialize checksum"));
	}
	hex_encode((char *) checksumbuf, sizeof checksumbuf, result);
	result[PG_SHA256_DIGEST_STRING_LENGTH - 1] = '\0';

	pg_hmac_free(hmac_ctx);

	return result;
}
#else
char *
str_to_sha256(const char *password, const char *salt)
{
	int	  password_len = strlen(password);
	uint8	checksumbuf[PG_SHA256_DIGEST_LENGTH];
	char	*result = palloc0(sizeof (char) * PG_SHA256_DIGEST_STRING_LENGTH);
	pg_sha256_ctx sha256_ctx;

	pg_sha256_init(&sha256_ctx);
	pg_sha256_update(&sha256_ctx, (uint8 *) password, password_len);
	pg_sha256_final(&sha256_ctx, checksumbuf);
	hex_encode((char *) checksumbuf, sizeof checksumbuf, result);
	result[PG_SHA256_DIGEST_STRING_LENGTH - 1] = '\0';

	return result;
}
#endif
#endif

/****
 * Password history feature
 ****/

/*
 * ===========================================================================
 * Memory-mapped password history store (option C).
 *
 * Layout of the mapped file:
 *   [ PgphMmapHeader ]
 *   [ int32 bucket[nbuckets] ]   (slot index of chain head, -1 = empty)
 *   [ PgphSlot slot[capacity] ]
 * Everything is referenced by integer index, never by pointer, so the mapping
 * is valid regardless of the base address in each process.
 * ===========================================================================
 */

static inline Size
pgph_bucket_off(void)
{
	return MAXALIGN(sizeof(PgphMmapHeader));
}

static inline Size
pgph_slots_off(uint32 nbuckets)
{
	return MAXALIGN(pgph_bucket_off() + (Size) nbuckets * sizeof(int32));
}

/* Map (creating/sizing if needed) the password history file. Process-local. */
static void
pgph_mmap_attach(void)
{
	uint32	nbuckets = (uint32) pgph_max;
	Size	filesize;

	filesize = pgph_slots_off(nbuckets) + (Size) pgph_max * sizeof(PgphSlot);
	filesize = TYPEALIGN(BLCKSZ, filesize);		/* pgBackRest-friendly */
	pgph_mmap_size = filesize;

#ifndef WIN32
	{
		int		fd;

		fd = BasicOpenFile(PGPH_DUMP_FILE, O_RDWR | O_CREAT | PG_BINARY);
		if (fd < 0)
			ereport(FATAL,
					(errcode_for_file_access(),
					 errmsg("could not open password history file \"%s\": %m",
							PGPH_DUMP_FILE)));
		if (ftruncate(fd, (off_t) filesize) != 0)
		{
			int		save_errno = errno;

			close(fd);
			errno = save_errno;
			ereport(FATAL,
					(errcode_for_file_access(),
					 errmsg("could not size password history file \"%s\": %m",
							PGPH_DUMP_FILE)));
		}
		pgph_base = mmap(NULL, filesize, PROT_READ | PROT_WRITE,
						 MAP_SHARED, fd, 0);
		close(fd);
		if (pgph_base == MAP_FAILED)
		{
			pgph_base = NULL;
			ereport(FATAL,
					(errcode_for_file_access(),
					 errmsg("could not mmap password history file \"%s\": %m",
							PGPH_DUMP_FILE)));
		}
	}
#else
	ereport(FATAL,
			(errmsg("credcheck password history mmap store is not yet supported on Windows")));
#endif

	pgph_hdr = (PgphMmapHeader *) pgph_base;
	pgph_buckets = (int32 *) (pgph_base + pgph_bucket_off());
	pgph_slots = (PgphSlot *) (pgph_base + pgph_slots_off(nbuckets));

	/* liveness sentinel so the existing "if (!pgph_hash)" guards keep working */
	pgph_hash = (HTAB *) pgph_base;
}

/* Initialise an empty table (first process / holds the lock). */
static void
pgph_tab_init(void)
{
	uint32	nbuckets = (uint32) pgph_max;
	int32	i;

	memset(pgph_base, 0, pgph_mmap_size);
	pgph_hdr->magic = PGPH_MMAP_MAGIC;
	pgph_hdr->version = PGPH_MMAP_VERSION;
	pgph_hdr->capacity = (uint32) pgph_max;
	pgph_hdr->nbuckets = nbuckets;
	pgph_hdr->nused = 0;

	for (i = 0; i < (int32) nbuckets; i++)
		pgph_buckets[i] = -1;

	for (i = 0; i < pgph_max; i++)
	{
		pgph_slots[i].used = 0;
		pgph_slots[i].next = (i + 1 < pgph_max) ? (i + 1) : -1;
	}
	pgph_hdr->freehead = (pgph_max > 0) ? 0 : -1;
}

static inline uint32 pgph_bucket_of(pgphHashKey *key);
static pgphEntry *pgph_tab_find(pgphHashKey *key);

/*
 * Rebuild the buckets and the free list from the content of the slots. The
 * file can come from a base backup taken while it was modified, or have been
 * partially written before a crash of the system: following a damaged list can
 * loop forever or read out of the mapping. Only done by the first process, at
 * startup.
 */
static void
pgph_tab_rebuild(void)
{
	int32		i;
	int32		nused = 0;
	int32		old_nused = pgph_hdr->nused;

	for (i = 0; i < (int32) pgph_hdr->nbuckets; i++)
		pgph_buckets[i] = -1;
	pgph_hdr->freehead = -1;

	for (i = (int32) pgph_hdr->capacity - 1; i >= 0; i--)
	{
		PgphSlot   *s = &pgph_slots[i];
		pgphHashKey *key = &s->entry.key;

		if (s->used == 1 && key->rolename[0] != '\0'
			&& memchr(key->rolename, '\0', sizeof(key->rolename)) != NULL
			&& memchr(key->password_hash, '\0', sizeof(key->password_hash)) != NULL
			&& pgph_tab_find(key) == NULL)
		{
			uint32		b = pgph_bucket_of(key);

			s->next = pgph_buckets[b];
			pgph_buckets[b] = i;
			nused++;
		}
		else
		{
			s->used = 0;
			s->next = pgph_hdr->freehead;
			pgph_hdr->freehead = i;
		}
	}
	pgph_hdr->nused = nused;

	if (nused != old_nused)
		ereport(LOG,
				(errmsg("credcheck: password history repaired, %d entries found instead of %d",
						nused, old_nused)));
}

static inline uint32
pgph_bucket_of(pgphHashKey *key)
{
	uint32	h;
#if PG_VERSION_NUM >= 130000
	h = hash_bytes((const unsigned char *) key, sizeof(pgphHashKey));
#else
	h = DatumGetUInt32(hash_any((const unsigned char *) key, sizeof(pgphHashKey)));
#endif

	return h % pgph_hdr->nbuckets;
}

static pgphEntry *
pgph_tab_find(pgphHashKey *key)
{
	int32	idx;

	if (!pgph_hdr)
		return NULL;

	idx = pgph_buckets[pgph_bucket_of(key)];
	while (idx != -1)
	{
		PgphSlot   *s = &pgph_slots[idx];

		if (s->used && memcmp(&s->entry.key, key, sizeof(pgphHashKey)) == 0)
			return &s->entry;
		idx = s->next;
	}
	return NULL;
}

static pgphEntry *
pgph_tab_enter(pgphHashKey *key, bool *found)
{
	uint32		b;
	int32		idx;
	pgphEntry  *existing = pgph_tab_find(key);

	if (existing)
	{
		if (found)
			*found = true;
		return existing;
	}
	if (found)
		*found = false;

	if (pgph_hdr->freehead == -1)
		return NULL;			/* table full */

	idx = pgph_hdr->freehead;
	pgph_hdr->freehead = pgph_slots[idx].next;

	b = pgph_bucket_of(key);
	pgph_slots[idx].used = 1;
	pgph_slots[idx].entry.key = *key;
	pgph_slots[idx].entry.password_date = 0;
	pgph_slots[idx].next = pgph_buckets[b];
	pgph_buckets[b] = idx;
	pgph_hdr->nused++;

	return &pgph_slots[idx].entry;
}

static bool
pgph_unlink_from_bucket(uint32 b, int32 target)
{
	int32	idx = pgph_buckets[b];
	int32	prev = -1;

	while (idx != -1)
	{
		if (idx == target)
		{
			if (prev == -1)
				pgph_buckets[b] = pgph_slots[idx].next;
			else
				pgph_slots[prev].next = pgph_slots[idx].next;
			return true;
		}
		prev = idx;
		idx = pgph_slots[idx].next;
	}
	return false;
}

static void
pgph_tab_remove(pgphHashKey *key)
{
	uint32	b = pgph_bucket_of(key);
	int32	idx = pgph_buckets[b];

	while (idx != -1)
	{
		PgphSlot   *s = &pgph_slots[idx];

		if (s->used && memcmp(&s->entry.key, key, sizeof(pgphHashKey)) == 0)
		{
			(void) pgph_unlink_from_bucket(b, idx);
			s->used = 0;
			s->next = pgph_hdr->freehead;
			pgph_hdr->freehead = idx;
			pgph_hdr->nused--;
			return;
		}
		idx = s->next;
	}
}

/* Change the key of an existing entry (ALTER ROLE ... RENAME). */
static void
pgph_tab_rekey(pgphEntry *entry, pgphHashKey *newkey)
{
	int32	idx = (int32) ((PgphSlot *) ((char *) entry
				- offsetof(PgphSlot, entry)) - pgph_slots);
	uint32	oldb = pgph_bucket_of(&pgph_slots[idx].entry.key);
	uint32	newb;

	(void) pgph_unlink_from_bucket(oldb, idx);
	pgph_slots[idx].entry.key = *newkey;
	newb = pgph_bucket_of(newkey);
	pgph_slots[idx].next = pgph_buckets[newb];
	pgph_buckets[newb] = idx;
}

static void
pgph_msync(int flags)
{
#ifndef WIN32
	if (pgph_base != NULL && pgph_mmap_size > 0)
		(void) msync(pgph_base, pgph_mmap_size, flags);
#endif
}

/*
 * Backward compatibility: read a legacy 5.x dump file (magic PGPH_FILE_HEADER)
 * into a palloc'd array and rename it out of the way, so the caller can build
 * the fresh mmap store and re-insert the entries. Returns NULL (and *n_out = 0)
 * when there is no legacy file. MUST run before the mapping is initialised,
 * because pgph_tab_init() memset()s through the mmap and would otherwise wipe
 * the legacy bytes still sitting in the same file.
 *
 * Runs identically on a standby (the dump arrives via the base backup), so the
 * 5.x -> 6.0 upgrade restart preserves the history on both primary and standby.
 */
static pgphEntry *
pgph_slurp_legacy(int32 *n_out)
{
	FILE	   *f;
	uint32		header = 0;
	uint32		ver = 0;
	int32		num = 0;
	int32		i;
	pgphEntry  *buf;

	*n_out = 0;

	f = AllocateFile(PGPH_DUMP_FILE, PG_BINARY_R);
	if (f == NULL)
		return NULL;

	if (fread(&header, sizeof(uint32), 1, f) != 1
		|| fread(&ver, sizeof(uint32), 1, f) != 1
		|| fread(&num, sizeof(int32), 1, f) != 1
		|| header != PGPH_FILE_HEADER || ver != PGPH_VERSION
		|| num <= 0 || num > INT_MAX / 1024)	/* same bound as the mmap store */
	{
		FreeFile(f);
		return NULL;			/* not a legacy dump (e.g. our mmap store) */
	}

	elog(LOG, "credcheck: migrating %d legacy password history entries to the mmap store",
		 num);

	buf = (pgphEntry *) malloc((Size) num * sizeof(pgphEntry));
	if (buf == NULL)
	{
		FreeFile(f);
		ereport(LOG, (errmsg("credcheck: out of memory migrating password history")));
		return NULL;
	}

	for (i = 0; i < num; i++)
	{
		if (fread(&buf[i], sizeof(pgphEntry), 1, f) != 1)
			break;
	}
	FreeFile(f);
	*n_out = i;

	/* archive the legacy file so the mmap store can take the canonical name */
	(void) durable_rename(PGPH_DUMP_FILE, PGPH_DUMP_FILE ".legacy-migrated", LOG);

	return buf;
}

/* qsort comparator, most recent password first */
static int
pgph_newest_first_cmp(const void *lhs, const void *rhs)
{
	TimestampTz l = ((const pgphEntry *) lhs)->password_date;
	TimestampTz r = ((const pgphEntry *) rhs)->password_date;

	if (l > r)
		return -1;
	else if (l < r)
		return +1;
	return 0;
}

/*
 * The layout of the store depends on credcheck.history_max_size. When this
 * parameter has changed since the store was created, read its entries into a
 * malloc'd array so that the caller can insert them into the new store, or the
 * change would silently erase the history and disable the reuse policy. If the
 * new store is smaller the oldest passwords are lost. Returns NULL (and *n_out
 * = 0) when there is nothing to convert. As for pgph_slurp_legacy(), it must
 * run before the file is mapped because the file is resized at that time.
 */
static pgphEntry *
pgph_slurp_resized(int32 *n_out)
{
	FILE	   *f;
	PgphMmapHeader hdr;
	PgphSlot	slot;
	pgphEntry  *buf;
	int32		n = 0;
	uint32		i;

	*n_out = 0;

	f = AllocateFile(PGPH_DUMP_FILE, PG_BINARY_R);
	if (f == NULL)
		return NULL;

	if (fread(&hdr, sizeof(hdr), 1, f) != 1
		|| hdr.magic != PGPH_MMAP_MAGIC || hdr.version != PGPH_MMAP_VERSION
		|| hdr.capacity == (uint32) pgph_max
		|| hdr.capacity == 0 || hdr.capacity > INT_MAX / 1024
		|| hdr.nbuckets != hdr.capacity
		|| fseeko(f, (off_t) pgph_slots_off(hdr.nbuckets), SEEK_SET) != 0)
	{
		FreeFile(f);
		return NULL;
	}

	buf = (pgphEntry *) malloc((Size) hdr.capacity * sizeof(pgphEntry));
	if (buf == NULL)
	{
		/* do not go further, the history would be erased */
		ereport(FATAL,
				(errcode(ERRCODE_OUT_OF_MEMORY),
				 errmsg("credcheck: out of memory resizing the password history")));
	}

	for (i = 0; i < hdr.capacity; i++)
	{
		if (fread(&slot, sizeof(slot), 1, f) != 1)
			break;
		if (slot.used != 1)
			continue;
		slot.entry.key.rolename[NAMEDATALEN - 1] = '\0';
		slot.entry.key.password_hash[PG_SHA256_DIGEST_STRING_LENGTH - 1] = '\0';
		buf[n++] = slot.entry;
	}
	FreeFile(f);

	if (n > pgph_max)
	{
		qsort(buf, n, sizeof(pgphEntry), pgph_newest_first_cmp);
		ereport(WARNING,
				(errmsg("credcheck: the %d oldest entries of the password history are removed",
						n - pgph_max),
				 errhint("credcheck.history_max_size is lower than the number of entries.")));
		n = pgph_max;
	}
	ereport(LOG,
			(errmsg("credcheck: password history resized from %u to %d entries, %d in use",
					hdr.capacity, pgph_max, n)));

	*n_out = n;
	return buf;
}

/*
 * Estimate anonymous shared memory: only the control struct lives in shared
 * memory now; the hash table itself is the memory-mapped file.
 */
static Size
pgph_memsize(void)
{
	return MAXALIGN(sizeof(pgphSharedState));
}

/*
 * Estimate shared memory space needed for auth failure history.
 */
static Size
pgaf_memsize(void)
{
	Size	    size;

	size = MAXALIGN(sizeof(pgafSharedState));
	size = add_size(size, hash_estimate_size(pgaf_max, sizeof(pgafEntry)));

	return size;
}


#if PG_VERSION_NUM >= 150000
static void
pghist_shmem_request(void)
{
	if (prev_shmem_request_hook)
		prev_shmem_request_hook();

	/*
	 * If you change code here, don't forget to also report the modifications in
	 * _PG_init() for pg14 and below.
	 */
	RequestAddinShmemSpace(pgph_memsize());
	RequestNamedLWLockTranche(PGPH_TRANCHE_NAME, 1);
	RequestAddinShmemSpace(pgaf_memsize());
	RequestNamedLWLockTranche(PGAF_TRANCHE_NAME, 1);
	if (lastlog_enabled)
	{
		RequestAddinShmemSpace(lastlog_memsize());
		RequestNamedLWLockTranche(LASTLOG_TRANCHE_NAME, 1);
	}
}
#endif


static void
pghist_shmem_startup(void)
{
	if (prev_shmem_startup_hook)
		prev_shmem_startup_hook();

	pgph_shmem_startup();

	pgaf_shmem_startup();

	lastlog_shmem_startup();
}

/*
 * shmem_startup hook: allocate or attach to shared memory,
 * then load any pre-existing password history from text file
 * or create it (even if empty) while the module is enabled.
 */
static void
pgph_shmem_startup(void)
{
	bool	found;
	pgphEntry  *migrated = NULL;
	int32	migrated_n = 0;

	/*
	 * Reset in case this is a restart within the postmaster. The mapping of the
	 * file is not released with the shared memory, do it here or there is one
	 * more after each crash of a backend (issue #114).
	 */
#ifndef WIN32
	if (pgph_base != NULL && pgph_mmap_size > 0)
		(void) munmap(pgph_base, pgph_mmap_size);
#endif
	pgph = NULL;
	pgph_hash = NULL;
	pgph_base = NULL;
	pgph_hdr = NULL;

	/* Create or attach to the anonymous control struct (LWLock holder). */
	LWLockAcquire(AddinShmemInitLock, LW_EXCLUSIVE);

	pgph = ShmemInitStruct("pg_password_history",
						   sizeof(pgphSharedState),
						   &found);
	if (!found)
		pgph->lock = &(GetNamedLWLockTranche(PGPH_TRANCHE_NAME))->lock;

	/*
	 * First process only: relocate an old global/ file, then slurp any legacy
	 * 5.x dump into memory BEFORE we map and initialise the store (the init
	 * memset writes through the mapping and would wipe the legacy bytes).
	 */
	if (!found)
	{
		FILE   *oldf = AllocateFile(PGPH_DUMP_FILE_OLD, PG_BINARY_R);

		if (oldf != NULL)
		{
			FreeFile(oldf);
			(void) durable_rename(PGPH_DUMP_FILE_OLD, PGPH_DUMP_FILE, LOG);
		}

		migrated = pgph_slurp_legacy(&migrated_n);
		if (migrated == NULL)
			migrated = pgph_slurp_resized(&migrated_n);
	}

	/* Attach the memory-mapped store (every process maps it locally). */
	pgph_mmap_attach();

	if (!found)
	{
		LWLockAcquire(pgph->lock, LW_EXCLUSIVE);

		/* Keep an existing valid 6.0 store; otherwise start empty. */
		if (!(pgph_hdr->magic == PGPH_MMAP_MAGIC
			  && pgph_hdr->version == PGPH_MMAP_VERSION
			  && pgph_hdr->capacity == (uint32) pgph_max
			  && pgph_hdr->nbuckets == (uint32) pgph_max))
			pgph_tab_init();
		else
			pgph_tab_rebuild();

		/* Re-insert the entries of a legacy or resized store, if any. */
		if (migrated != NULL)
		{
			int32	i;

			for (i = 0; i < migrated_n; i++)
			{
				pgphEntry  *e = pgph_tab_enter(&migrated[i].key, NULL);

				if (e)
					e->password_date = migrated[i].password_date;
			}
			free(migrated);
			pgph_msync(MS_SYNC);
		}
		else
			pgph_msync(MS_ASYNC);

		LWLockRelease(pgph->lock);
	}

	LWLockRelease(AddinShmemInitLock);
}

static pgphEntry *
pgph_entry_alloc(pgphHashKey *key, TimestampTz password_date)
{
	pgphEntry  *entry;
	bool	found;

	entry = pgph_tab_enter(key, &found);
	if (entry == NULL)
	{
		ereport(LOG,
				(errcode(ERRCODE_OUT_OF_MEMORY),
				 errmsg("can not allocate enough memory for new entry in password history cache."),
				 errhint("You shoul increase credcheck.history_max_size.")));
		return NULL;
	}

	/* New entry, set the timestamp */
	if (!found)
		entry->password_date = password_date;

	return entry;
}

/*
 * Remove an entry of the auth failure cache to make room for a new one: the
 * oldest among those with the lowest number of failures. The roles that are
 * banned are never removed, otherwise failures on other roles would lift a
 * ban. Returns false if there is nothing to remove. The caller must hold
 * pgaf->lock exclusively.
 */
static bool
pgaf_entry_evict(void)
{
	HASH_SEQ_STATUS hash_seq;
	pgafEntry  *entry;
	pgafHashKey victim;
	float		victim_count = 0;
	TimestampTz victim_date = 0;
	bool		found = false;

	hash_seq_init(&hash_seq, pgaf_hash);
	while ((entry = hash_seq_search(&hash_seq)) != NULL)
	{
		if (entry->failure_count >= fail_max)
			continue;
		if (!found || entry->failure_count < victim_count
			|| (entry->failure_count == victim_count
				&& entry->last_failure < victim_date))
		{
			victim = entry->key;
			victim_count = entry->failure_count;
			victim_date = entry->last_failure;
			found = true;
		}
	}
	if (!found)
		return false;

	elog(DEBUG1, "auth failure cache is full, remove the entry of role %u", victim.roleid);
	hash_search(pgaf_hash, &victim, HASH_REMOVE, NULL);

	return true;
}

static pgafEntry *
pgaf_entry_alloc(pgafHashKey *key, float failure_count)
{
	pgafEntry  *entry;
	bool	found;

	if (hash_get_num_entries(pgaf_hash) >= pgaf_max && !pgaf_entry_evict())
	{
		ereport(LOG,
				(errcode(ERRCODE_OUT_OF_MEMORY),
				 errmsg("can not allocate enough memory for new entry in auth failure cache."),
				 errhint("You should increase credcheck.auth_failure_cache_size.")));
		return NULL;
	}

	/* Find or create an entry with desired hash code */
	entry = (pgafEntry *) hash_search(pgaf_hash, key, HASH_ENTER, &found);

	/* New entry */
	if (!found)
	{
		/*
		 * Always initialize banned_date: dynahash does not zero reused slots,
		 * so a sub-threshold entry could otherwise inherit a stale timestamp
		 * from a previously banned role and show up wrongly in pg_banned_role.
		 */
		entry->failure_count = failure_count;
		entry->last_failure = GetCurrentTimestamp();
		if (failure_count >= fail_max)
			entry->banned_date = GetCurrentTimestamp();
		else
			entry->banned_date = 0;
	}

	return entry;
}


/*
 * Flush password history to disk.
 *
 * With the memory-mapped store (option C) the history *is* the file, so a
 * "flush" is just an msync(); the kernel handles the rest of the write-back.
 * Kept under this name because it is called from every mutation path and from
 * the WAL redo routine. The caller must hold pgph->lock exclusively.
 */
static void
flush_password_history(void)
{
	if (!pgph || !pgph_base)
		return;

	elog(DEBUG1, "flushing password history (msync) to file %s", PGPH_DUMP_FILE);
	pgph_msync(MS_ASYNC);
}

static void
pgaf_shmem_startup(void)
{
	bool	found;
	HASHCTL     info;

	/* reset in case this is a restart within the postmaster */
	pgaf = NULL;
	pgaf_hash = NULL;

	/*
	 * Create or attach to the shared memory state, including hash table
	 */
	LWLockAcquire(AddinShmemInitLock, LW_EXCLUSIVE);

	pgaf = ShmemInitStruct("pg_auth_failure_history",
						   sizeof(pgafSharedState),
						   &found);

	if (!found)
	{
		/* First time through ... */
		pgaf->lock = &(GetNamedLWLockTranche(PGAF_TRANCHE_NAME))->lock;
	}

	memset(&info, 0, sizeof(info));
	info.keysize = sizeof(pgafHashKey);
	info.entrysize = sizeof(pgafEntry);
	pgaf_hash = ShmemInitHash("pg_auth_failure_history hash",
#if PG_VERSION_NUM < 190000
							  pgaf_max, pgaf_max,
#else
							  pgaf_max,
#endif
							  &info,
							  HASH_ELEM | HASH_BLOBS);

	LWLockRelease(AddinShmemInitLock);
}

PG_FUNCTION_INFO_V1(pg_password_history_reset);

/*
 * Reset password history.
 */
Datum
pg_password_history_reset(PG_FUNCTION_ARGS)
{
	char	*username;
	int	 num_removed = 0;
	int32	_i;
	pgphEntry  *entry;

	/* Safety check... */
	if (!pgph || !pgph_hash)
		return 0;

	/* Only superusers can reset the history */
	if (!superuser())
		ereport(ERROR, (errmsg("only superuser can reset password history")));

	/*
	 * Mutations are replicated through the credcheck custom WAL resource
	 * manager, so this function must not be invoked while in recovery.
	 */
#if PG_VERSION_NUM >= 150000
	if (RecoveryInProgress())
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("recovery is in progress"),
				 errhint("pg_password_history_reset() cannot be executed during recovery.")));
#endif

	/* Get the username to filter the entries to remove if one specified */
	if (PG_NARGS() > 0)
		username = PG_GETARG_CSTRING(0);
	else
		username = NULL;

	/* Lookup the hash table entry with exclusive lock. */
	LWLockAcquire(pgph->lock, LW_EXCLUSIVE);

	for (_i = 0; _i < (int32) pgph_hdr->capacity; _i++)
	{
		if (!pgph_slots[_i].used)
			continue;
		entry = &pgph_slots[_i].entry;
		if (username == NULL || strcmp(entry->key.rolename, username) == 0)
		{
			pgph_tab_remove(&entry->key);
			num_removed++;
		}
	}

	/* Flush the new entry to disk */
	if (num_removed > 0)
	{
#if PG_VERSION_NUM >= 150000
		credcheck_xlog_pwd_reset(username);
#endif
		flush_password_history();
	}

	LWLockRelease(pgph->lock);

	PG_RETURN_INT32(num_removed);
}

PG_FUNCTION_INFO_V1(pg_password_history);

/*
 * Show content of the password history.
 */
Datum
pg_password_history(PG_FUNCTION_ARGS)
{
	pg_password_history_internal(fcinfo);

	return (Datum) 0;
}

/* Common code for all versions of pg_password_history() */
static void
pg_password_history_internal(FunctionCallInfo fcinfo)
{
	ReturnSetInfo *rsinfo = (ReturnSetInfo *) fcinfo->resultinfo;
	TupleDesc	tupdesc;
	Tuplestorestate *tupstore;
	MemoryContext per_query_ctx;
	MemoryContext oldcontext;
	int32	_i;
	pgphEntry  *entry;
	/*
	 * The hash is a single round of (HMAC-)SHA256 and the one of the current
	 * password is in the history: it is much easier to break than the verifier
	 * stored in pg_authid. Like pg_authid.rolpassword, only show it to the
	 * superusers, the members of pg_read_all_stats get a NULL.
	 */
	bool		show_hash = superuser();

	/* Safety check... */
	if (!pgph || !pgph_hash)
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("credcheck must be loaded via shared_preload_libraries to use password history")));

	/* check to see if caller supports us returning a tuplestore */
	if (rsinfo == NULL || !IsA(rsinfo, ReturnSetInfo))
		ereport(ERROR,
				(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
				 errmsg("set-valued function called in context that cannot accept a set")));
	if (!(rsinfo->allowedModes & SFRM_Materialize))
		ereport(ERROR,
				(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
				 errmsg("materialize mode required, but it is not allowed in this context")));

	/* Switch into long-lived context to construct returned data structures */
	per_query_ctx = rsinfo->econtext->ecxt_per_query_memory;
	oldcontext = MemoryContextSwitchTo(per_query_ctx);

	/* Build a tuple descriptor for our result type */
	if (get_call_result_type(fcinfo, NULL, &tupdesc) != TYPEFUNC_COMPOSITE)
		elog(ERROR, "return type must be a row type");

	tupstore = tuplestore_begin_heap(true, false, work_mem);
	rsinfo->returnMode = SFRM_Materialize;
	rsinfo->setResult = tupstore;
	rsinfo->setDesc = tupdesc;

	MemoryContextSwitchTo(oldcontext);

	/*
	 * Get shared lock, iterate over the hashtable entries.
	 *
	 * With a large hash table, we might be holding the lock rather longer
	 * than one could wish.  However, this only blocks creation of new hash
	 * table entries, and the larger the hash table the less likely that is to
	 * be needed.
	 */
	LWLockAcquire(pgph->lock, LW_SHARED);

	for (_i = 0; _i < (int32) pgph_hdr->capacity; _i++)
	{
		Datum	   values[PG_PASSWORD_HISTORY_COLS];
		bool	    nulls[PG_PASSWORD_HISTORY_COLS];
		int		     i = 0;

		if (!pgph_slots[_i].used)
			continue;
		entry = &pgph_slots[_i].entry;

		memset(values, 0, sizeof(values));
		memset(nulls, 0, sizeof(nulls));

		values[i++] = CStringGetDatum(entry->key.rolename);
		values[i++] = TimestampTzGetDatum(entry->password_date);
		if (show_hash)
			values[i++] = CStringGetTextDatum(entry->key.password_hash);
		else
			nulls[i++] = true;

		tuplestore_putvalues(tupstore, tupdesc, values, nulls);
	}

	/* clean up and return the tuplestore */
	LWLockRelease(pgph->lock);
}

PG_FUNCTION_INFO_V1(pg_password_history_timestamp);

/*
 * Change the password_date of all entries in password history
 * for a specified user. Proposed for testing purpose only.
 */
Datum
pg_password_history_timestamp(PG_FUNCTION_ARGS)
{
	char	*username = PG_GETARG_CSTRING(0);
	TimestampTz new_timestamp = PG_GETARG_TIMESTAMPTZ(1);
	pgphEntry  *entry;
	int	 num_changed = 0;
	int32	_i;

	/* Safety check... */
	if (!pgph || !pgph_hash)
		return 0;

	/* Only superusers can reset the history */
	if (!superuser())
		ereport(ERROR, (errmsg("only superuser can change timestamp in password history")));

	/*
	 * Mutations are replicated through the credcheck custom WAL resource
	 * manager, so this function must not be invoked while in recovery.
	 */
#if PG_VERSION_NUM >= 150000
	if (RecoveryInProgress())
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("recovery is in progress"),
				 errhint("pg_password_history_timestamp() cannot be executed during recovery.")));
#endif

	/* Lookup the hash table entry with exclusive lock. */
	LWLockAcquire(pgph->lock, LW_EXCLUSIVE);

	for (_i = 0; _i < (int32) pgph_hdr->capacity; _i++)
	{
		if (!pgph_slots[_i].used)
			continue;
		entry = &pgph_slots[_i].entry;
		if (strcmp(entry->key.rolename, username) == 0)
		{
			entry->password_date = new_timestamp;
#if PG_VERSION_NUM >= 150000
			credcheck_xlog_pwd_add(username, entry->key.password_hash, new_timestamp);
#endif
			num_changed++;
		}
	}

	/* Flush the new entry to disk */
	if (num_changed > 0)
	{
#if PG_VERSION_NUM >= 150000
		/* See credcheck_xlog_pwd_reset() for why we flush. */
		XLogFlush(XactLastRecEnd);
#endif
		flush_password_history();
	}

	LWLockRelease(pgph->lock);

	PG_RETURN_INT32(num_changed);
}

PG_FUNCTION_INFO_V1(pg_check_password);

/*
 * SQL-callable wrapper exposing the internal check_password() routine so a
 * user can validate a candidate password against the configured credcheck
 * username/password policy *without* actually creating or altering a role.
 */
Datum
pg_check_password(PG_FUNCTION_ARGS)
{
	char	   *username;
	char	   *password;

	if (PG_ARGISNULL(0) || PG_ARGISNULL(1))
		ereport(ERROR,
				(errcode(ERRCODE_NULL_VALUE_NOT_ALLOWED),
				 errmsg("username and password must not be NULL")));

	username = NameStr(*(PG_GETARG_NAME(0)));
	password = text_to_cstring(PG_GETARG_TEXT_PP(1));

	check_password(username, password, PASSWORD_TYPE_PLAINTEXT,
				   (Datum) 0, true);

	PG_RETURN_BOOL(true);
}

/*
 * Cheap, case-insensitive test for the substring "passw", used to avoid
 * lexing every single log line when there cannot be a password to redact.
 */
static bool
query_has_password(const char *s)
{
	if (s == NULL)
		return false;

	for (; *s; s++)
	{
		if ((s[0] == 'p' || s[0] == 'P') &&
			(s[1] == 'a' || s[1] == 'A') &&
			(s[2] == 's' || s[2] == 'S') &&
			(s[3] == 's' || s[3] == 'S') &&
			(s[4] == 'w' || s[4] == 'W'))
			return true;
	}
	return false;
}

/*
 * Password masking lexer (no_password_logging, pg_lastlog).
 *
 * The text is scanned as SQL so that the PASSWORD keyword is only matched as
 * real SQL and not inside comments, quoted identifiers or ordinary data. The
 * bodies of dollar-quoted strings and string literals that contain the word
 * "password" are scanned again as SQL, so that a password in a DO block, a
 * function body or EXECUTE text is masked too (issue #88). Inside a string
 * literal a quote is written as two quotes, so a nested scan uses a quote
 * length 'q' that doubles at each level: a literal at level q starts and ends
 * with q quotes and an embedded quote is 2q quotes.
 *
 * Masking overwrites the characters of the secret with '.', in place: the
 * length of the text never changes.
 */
#define MASK_MAX_DEPTH 4
/* see mask_context() */
#define MASK_CONTEXT_WINDOW 4096

static void mask_sql(char *p, char *end, int q, int depth);

/*
 * A backslash is an escape character in an ordinary string constant when
 * standard_conforming_strings is off, which is no longer possible since
 * PostgreSQL 19.
 */
#if PG_VERSION_NUM >= 190000
#define PLAIN_STRING_IS_ESTR	false
#else
#define PLAIN_STRING_IS_ESTR	(!standard_conforming_strings)
#endif

/* Is there a run of at least n quotes at p? */
static bool
is_quote_run(const char *p, const char *end, int n)
{
	if (end - p < n)
		return false;
	for (int i = 0; i < n; i++)
		if (p[i] != '\'')
			return false;
	return true;
}

/* Case-insensitive search of "passw" in [p, end). */
static bool
range_has_password(const char *p, const char *end)
{
	for (; end - p >= 5; p++)
	{
		if (pg_strncasecmp(p, "passw", 5) == 0)
			return true;
	}
	return false;
}

static char *
skip_ws(char *p, char *end)
{
	while (p < end && isspace((unsigned char) *p))
		p++;
	return p;
}

/*
 * If p starts a comment return the position after it, otherwise NULL. A line
 * comment ends before its newline. Block comments can be nested.
 */
static char *
skip_comment(char *p, char *end)
{
	if (p + 1 >= end)
		return NULL;

	if (p[0] == '-' && p[1] == '-')
	{
		while (p < end && *p != '\n' && *p != '\r')
			p++;
		return p;
	}

	if (p[0] == '/' && p[1] == '*')
	{
		int			cdepth = 1;

		p += 2;
		while (p < end && cdepth > 0)
		{
			if (p + 1 < end && p[0] == '/' && p[1] == '*')
			{
				cdepth++;
				p += 2;
			}
			else if (p + 1 < end && p[0] == '*' && p[1] == '/')
			{
				cdepth--;
				p += 2;
			}
			else
				p++;
		}
		return p;
	}

	return NULL;
}

/* Skip whitespace and comments. */
static char *
skip_ws_comments(char *p, char *end)
{
	char	   *next;

	for (;;)
	{
		p = skip_ws(p, end);
		if ((next = skip_comment(p, end)) == NULL)
			return p;
		p = next;
	}
}

/*
 * A string constant can be continued by another one when they are separated
 * by whitespace with at least one newline, line comments are allowed in
 * between. If such a segment follows p return the position of its first
 * quote, otherwise NULL.
 */
static char *
next_string_segment(char *p, char *end, int q)
{
	bool		newline = false;

	while (p < end)
	{
		if (*p == '\n' || *p == '\r')
			newline = true;
		else if (p + 1 < end && p[0] == '-' && p[1] == '-')
		{
			p = skip_comment(p, end);
			continue;
		}
		else if (!isspace((unsigned char) *p))
			break;
		p++;
	}

	if (newline && is_quote_run(p, end, q))
		return p;
	return NULL;
}

/*
 * If p starts a dollar quote ($tag$ or $$), return a pointer to the first
 * character of its body and set *taglen, otherwise return NULL. As in the
 * PostgreSQL lexer the tag cannot start with a digit.
 */
static char *
dollar_quote_start(char *p, char *end, size_t *taglen)
{
	char	   *t = p + 1;

	if (p >= end || *p != '$')
		return NULL;
	if (t < end && isdigit((unsigned char) *t))
		return NULL;
	while (t < end && (*t == '_' || isalnum((unsigned char) *t) || IS_HIGHBIT_SET(*t)))
		t++;
	if (t >= end || *t != '$')
		return NULL;
	*taglen = (size_t) (t - p) + 1;
	return t + 1;
}

/*
 * Find the end of a dollar-quoted body starting at 'body' and closed by the
 * tag at 'tag'. Returns the position of the closing tag, or 'end'.
 */
static char *
dollar_quote_end(char *body, char *end, const char *tag, size_t taglen)
{
	for (; (size_t) (end - body) >= taglen; body++)
	{
		if (*body == '$' && strncmp(body, tag, taglen) == 0)
			return body;
	}
	return end;
}

/*
 * Mask the passwords in the body of an escape string constant (E'...'), as in
 * EXECUTE E'ALTER ROLE x PASSWORD \'secret\''. The quotes of the embedded SQL
 * can be written in many ways here, so everything that follows a PASSWORD
 * keyword and something that looks like a quote is masked.
 */
static void
mask_estr_body(char *p, char *end)
{
	for (; end - p > 8; p++)
	{
		char	   *v;

		if (pg_strncasecmp(p, "password", 8) != 0)
			continue;

		v = p + 8;
		while (v < end)
		{
			if (isspace((unsigned char) *v) || *v == '=' || *v == '>' || *v == ':')
				v++;
			else if (end - v >= 2 && *v == '\\' && strchr("nrt", v[1]) != NULL)
				v += 2;
			else
				break;
		}
		/* E'..' or U&'..' inside the string */
		if (end - v >= 2 && (*v == 'E' || *v == 'e') && (v[1] == '\'' || v[1] == '\\'))
			v++;
		else if (end - v >= 2 && (*v == 'U' || *v == 'u') && v[1] == '&')
			v += 2;

		if (v < end && (*v == '\'' || *v == '\\' || *v == '$'))
		{
			memset(v, '.', end - v);
			return;
		}
	}
}

/*
 * Handle a string literal of quote length q starting at p (on its first
 * quote). The body is masked when 'mask' is true, otherwise scanned again as
 * SQL if it may contain a password. Returns the position after the literal.
 */
static char *
lex_string(char *p, char *end, int q, bool estr, bool mask, int depth)
{
	char	   *body = p + q;
	char	   *b = body;

	while (b < end)
	{
		if (estr && *b == '\\' && b + 1 < end)
		{
			if (mask)
				b[0] = b[1] = '.';
			b += 2;
			continue;
		}
		if (is_quote_run(b, end, 2 * q))
		{
			/* embedded quote */
			if (mask)
				memset(b, '.', 2 * q);
			b += 2 * q;
			continue;
		}
		if (is_quote_run(b, end, q))
		{
			if (!mask && estr)
				mask_estr_body(body, b);
			else if (!mask && depth < MASK_MAX_DEPTH
				&& range_has_password(body, b))
				mask_sql(body, b, 2 * q, depth + 1);
			return b + q;
		}
		if (mask)
			*b = '.';
		b++;
	}
	/* unterminated (for example truncated text): handled up to the end */
	if (!mask && estr)
		mask_estr_body(body, end);
	else if (!mask && depth < MASK_MAX_DEPTH && range_has_password(body, end))
		mask_sql(body, end, 2 * q, depth + 1);
	return end;
}

/*
 * Handle a dollar-quoted string starting at p. The body is masked when
 * 'mask' is true, otherwise scanned again as SQL. Returns the position after
 * the closing tag, or NULL if p does not start a dollar quote.
 */
static char *
lex_dollar(char *p, char *end, int q, bool mask, int depth)
{
	size_t		taglen;
	char	   *body = dollar_quote_start(p, end, &taglen);
	char	   *close;

	if (body == NULL)
		return NULL;
	close = dollar_quote_end(body, end, p, taglen);
	if (mask)
		memset(body, '.', close - body);
	else if (depth < MASK_MAX_DEPTH && range_has_password(body, close))
		mask_sql(body, close, q, depth + 1);
	return (close < end) ? close + taglen : end;
}

/* Position of what follows a PASSWORD keyword: skip comments and operator. */
static char *
password_value_start(char *p, char *end)
{
	char	   *lit = skip_ws_comments(p, end);

	/* named argument: password => '...' / password := '...' */
	if (end - lit >= 2 && ((lit[0] == '=' && lit[1] == '>') ||
						   (lit[0] == ':' && lit[1] == '=')))
		lit = skip_ws_comments(lit + 2, end);
	/* PASSWORD = '...' is a common mistake: rejected, but the text is logged */
	else if (lit < end && *lit == '=')
		lit = skip_ws_comments(lit + 1, end);

	return lit;
}

/*
 * Names whose value is masked: PASSWORD, and the sslpassword option of the
 * foreign data wrappers based on libpq.
 */
static bool
is_password_name(const char *name, size_t len)
{
	return (len == 8 && pg_strncasecmp(name, "password", 8) == 0) ||
		(len == 11 && pg_strncasecmp(name, "sslpassword", 11) == 0);
}

/*
 * Mask the value following a PASSWORD keyword (or a "password" named
 * argument) if it is a literal. Returns the position to continue from.
 */
static char *
mask_password_value(char *p, char *end, int q, int depth)
{
	char	   *lit = password_value_start(p, end);
	char	   *next;
	bool		estr = false;

	if (lit < end && (*lit == 'E' || *lit == 'e') && is_quote_run(lit + 1, end, q))
	{
		/* E'...' escape string constant */
		estr = true;
		lit++;
	}
	else if (end - lit >= 2 && (lit[0] == 'U' || lit[0] == 'u') && lit[1] == '&'
			 && is_quote_run(lit + 2, end, q))
	{
		/* U&'...' string constant with Unicode escapes */
		lit += 2;
	}
	else if (!is_quote_run(lit, end, q))
	{
		if ((next = lex_dollar(lit, end, q, true, depth)) != NULL)
			return next;
		/* PASSWORD NULL / PASSWORD $1 / ...: nothing to mask */
		return p;
	}
	else
		estr = PLAIN_STRING_IS_ESTR;

	/* mask the literal and the segments that continue it on other lines */
	do
	{
		next = lex_string(lit, end, q, estr, true, depth);
	} while ((lit = next_string_segment(next, end, q)) != NULL);

	return next;
}

static void
mask_sql(char *p, char *end, int q, int depth)
{
	int			paren = 0;
	int			mask_paren = -1;	/* inside pg_check_password(...) */

	while (p < end)
	{
		unsigned char c = (unsigned char) *p;
		char	   *next;

		/* line or block comment */
		if ((next = skip_comment(p, end)) != NULL)
		{
			p = next;
			continue;
		}

		/* quoted identifier */
		if (c == '"')
		{
			char	   *start = ++p;

			while (p < end)
			{
				if (*p == '"')
				{
					if (p + 1 < end && p[1] == '"')
					{
						p += 2;
						continue;
					}
					p++;
					/* "password" is also a valid name for an option */
					if (is_password_name(start, p - start - 1))
						p = mask_password_value(p, end, q, depth);
					break;
				}
				p++;
			}
			continue;
		}

		/* dollar-quoted string */
		if (c == '$' && (next = lex_dollar(p, end, q, mask_paren >= 0, depth)) != NULL)
		{
			p = next;
			continue;
		}

		/* string literal */
		if (is_quote_run(p, end, q))
		{
			p = lex_string(p, end, q, PLAIN_STRING_IS_ESTR, mask_paren >= 0, depth);
			continue;
		}

		if (c == '(')
		{
			paren++;
			p++;
			continue;
		}
		if (c == ')')
		{
			if (paren == mask_paren)
				mask_paren = -1;
			if (paren > 0)
				paren--;
			p++;
			continue;
		}

		/* identifier or keyword */
		if (c == '_' || isalpha(c) || IS_HIGHBIT_SET(c))
		{
			char	   *start = p;
			size_t		len;

			p++;
			while (p < end && (*p == '_' || *p == '$' || isalnum((unsigned char) *p)
							   || IS_HIGHBIT_SET(*p)))
				p++;
			len = (size_t) (p - start);

			/* E'...' escape string constant */
			if (len == 1 && (start[0] == 'E' || start[0] == 'e')
				&& is_quote_run(p, end, q))
			{
				p = lex_string(p, end, q, true, mask_paren >= 0, depth);
				continue;
			}

			if (is_password_name(start, len))
			{
				p = mask_password_value(p, end, q, depth);
				continue;
			}

			/* every literal argument of pg_check_password() is masked */
			if (len == 17 && pg_strncasecmp(start, "pg_check_password", 17) == 0)
			{
				char	   *lp = skip_ws(p, end);

				if (lp < end && *lp == '(' && mask_paren < 0)
				{
					paren++;
					mask_paren = paren;
					p = lp + 1;
				}
			}
			continue;
		}
		p++;
	}
}

/*
 * Mask, in place, the passwords found in the SQL text 's': the value of every
 * PASSWORD '<literal>' clause (including FDW-style "password '<literal>'"
 * options and dollar-quoted values), the same inside DO blocks, routine
 * bodies and other string literals, and the arguments of pg_check_password().
 */
static void
mask_passwords(char *s)
{
	if (s == NULL)
		return;

	mask_sql(s, s + strlen(s), 1, 0);
}

/*
 * Mask, in place, the passwords found in the context of an error. The SQL is
 * there surrounded by double quotes that are not escaped, for example
 *   SQL statement "CREATE ROLE x PASSWORD 'secret'"
 * so the text can not be read as SQL (issue #109). Mask the value found after
 * each PASSWORD keyword, wherever it is.
 */
static void
mask_context(char *s)
{
	char	   *end;
	char	   *p;

	if (!query_has_password(s))
		return;

	end = s + strlen(s);
	for (p = s; end - p > 8; p++)
	{
		char	   *v = p + 8;
		char	   *start = p;
		char	   *limit;
		char	   *lit;
		char	   *quote;
		int			nquotes = 0;

		if (pg_strncasecmp(p, "password", 8) != 0)
			continue;
		/* look for the whole word */
		if (p - s >= 3 && pg_strncasecmp(p - 3, "ssl", 3) == 0)
			start = p - 3;
		if ((start > s && (start[-1] == '_' || isalnum((unsigned char) start[-1])
						   || IS_HIGHBIT_SET(start[-1])))
			|| *v == '_' || isalnum((unsigned char) *v) || IS_HIGHBIT_SET(*v))
			continue;
		if (*v == '"')
			v++;

		/*
		 * Limit the distance between the keyword and its value, a text full of
		 * keywords and comments would take a quadratic time.
		 */
		limit = (end - v > MASK_CONTEXT_WINDOW) ? v + MASK_CONTEXT_WINDOW : end;
		lit = password_value_start(v, limit);
		if (lit >= limit)
			continue;

		/* in an escape string constant: PASSWORD \'secret\' */
		quote = lit;
		if (*quote == 'E' || *quote == 'e')
			quote++;
		else if ((*quote == 'U' || *quote == 'u') && quote[1] == '&')
			quote += 2;
		if (*quote == '\\')
		{
			while (quote < end && *quote != '\n')
				*quote++ = '.';
			p = quote - 1;
			continue;
		}

		/*
		 * The statement can itself be in a string constant, where the quotes
		 * are doubled at each level: a value starts with 1, 2, 4... quotes,
		 * more if the password itself starts with a quote.
		 */
		while (quote[nquotes] == '\'')
			nquotes++;

		p = mask_password_value(lit, end,
								(nquotes > 0) ? (nquotes & -nquotes) : 1, 0) - 1;
	}
}

/* Case-insensitive search of a call to pg_check_password(). */
static bool
calls_check_password(const char *s)
{
	if (s == NULL)
		return false;
	for (; *s; s++)
	{
		if (pg_strncasecmp(s, "pg_check_password", 17) == 0)
			return true;
	}
	return false;
}

/* Mask, in place, all the string literals found in 's'. */
static void
mask_literals(char *s)
{
	char	   *end;

	if (s == NULL)
		return;

	end = s + strlen(s);
	while (s < end)
	{
		if (*s == '\'')
			s = lex_string(s, end, 1, false, true, 0);
		else
			s++;
	}
}

static void
fix_log(ErrorData *edata)
{
	/* Do not expose the password in the log. */
	if (no_password_logging)
	{
		/*
		 * Mask the password literal anywhere it could reach the log, for every
		 * log level: log_statement / log_min_duration_statement emit at LOG,
		 * policy violations and other failures at ERROR.
		 */
		/*
		 * The values of the bind parameters are logged in the detail or the
		 * context ("Parameters: $1 = '...'"), without the word password.
		 */
		if (calls_check_password(edata->message) ||
			calls_check_password(debug_query_string))
		{
			mask_literals(edata->detail);
			mask_literals(edata->detail_log);
			mask_literals(edata->context);
		}

		if (query_has_password(edata->message))
			mask_passwords(edata->message);
		if (query_has_password(edata->detail))
			mask_passwords(edata->detail);
		if (query_has_password(edata->detail_log))
			mask_passwords(edata->detail_log);
		if (calls_check_password(edata->context))
			mask_literals(edata->context);
		mask_context(edata->context);
		if (query_has_password(edata->internalquery))
			mask_passwords(edata->internalquery);

		/*
		 * The "STATEMENT: ..." line attached to an error is printed by
		 * send_message_to_server_log() straight from debug_query_string, not
		 * from edata, so it must be masked too. The query text itself cannot
		 * be modified: a message can be logged before the statement is parsed
		 * (the DEBUG2 "parse" message of the extended query protocol, the
		 * DEBUG5 transaction state messages) and the password would then be
		 * stored as dots. Make debug_query_string point to a masked copy
		 * instead. The copy lives in MessageContext, the backend clears
		 * debug_query_string before that context is reset. When the copy
		 * cannot be allocated the statement is not printed at all.
		 */
		if (debug_query_string != NULL &&
			query_has_password(debug_query_string))
		{
			char	   *masked = NULL;

			if (MessageContext != NULL && CritSectionCount == 0)
				masked = MemoryContextAllocExtended(MessageContext,
													strlen(debug_query_string) + 1,
													MCXT_ALLOC_NO_OOM);
			if (masked == NULL)
				edata->hide_stmt = true;
			else
			{
				strcpy(masked, debug_query_string);
				mask_passwords(masked);
				/* nothing to hide, or the text is already a masked copy */
				if (strcmp(masked, debug_query_string) == 0)
					pfree(masked);
				else
					debug_query_string = masked;
			}
		}
	}

	/* Continue chain to previous hook */
	if (prev_log_hook)
		(*prev_log_hook) (edata);
}

static void
credcheck_max_auth_failure(Port *port, int status)
{

	/* Inject a short delay if authentication failed. */
	if (status != STATUS_OK)
		pg_usleep(1000L * auth_delay_milliseconds);

	/*
	 * Refuse a successfully authenticated login outside the allowed days and
	 * hours. This is done before the max_auth_failure processing so that a
	 * refused login neither resets nor increments the failure counter, and
	 * is not recorded in lastlog. Failed authentications are left alone: the
	 * client must not learn anything about the policy before authenticating.
	 */
	if (status == STATUS_OK)
		check_login_time(port);

	/*
	 * check for max auth failure, unless the user is whitelisted for it. The
	 * whitelist does not exempt the user from the lastlog history below.
	 */
	if (fail_max > 0 && status != STATUS_EOF &&
		!is_in_whitelist(port->user_name, max_auth_whitelist))
	{
		Oid userOid =  get_role_oid(port->user_name, true);

		if (userOid != InvalidOid)
		{
			float fail_num = get_auth_failure(port->user_name, userOid, status);

			/* register the auth failure if we not reach allowed max failure */
			if (status == STATUS_ERROR && fail_num <= fail_max)
				fail_num = save_auth_failure(port, userOid);

			/* reject, this account has been banned */
			if (fail_num >= fail_max)
			{
				/*
				 * if superuser have been banned, restore the access if requested
				 * through credcheck.reset_superuser and a configuration reload
				 */
				if (reset_superuser && userOid == 10)
					remove_auth_failure(port->user_name, userOid);
				else
					ereport(FATAL, (errmsg("rejecting connection, user '%s' has been banned", port->user_name)));
			}

			/* connection is ok and we have not reach the failure limit, let's reset the counter */
			if (status == STATUS_OK  && fail_num < fail_max)
				remove_auth_failure(port->user_name, userOid);
		}
	}

	/* Record the successful login in the lastlog history. */
	if (status == STATUS_OK)
		lastlog_record_login(port);

	if (prev_ClientAuthentication)
		prev_ClientAuthentication(port, status);

}

static float
get_auth_failure(const char *username, Oid userid, int status)
{
	pgafHashKey key;
	pgafEntry  *entry;
	float fail_cnt = 0;

	Assert(username != NULL);

	if (fail_max == 0)
		return 0;

	/* Safety check... */
	if (!pgaf || !pgaf_hash)
		return 0;

	/* Set up key for hashtable search */
	key.roleid = userid ;

	/* Lookup the hash table entry with exclusive lock. */
	LWLockAcquire(pgaf->lock, LW_EXCLUSIVE);

	/* Create new entry, if not present */
	entry = (pgafEntry *) hash_search(pgaf_hash, &key, HASH_FIND, NULL);
	if (entry)
		fail_cnt = entry->failure_count;

	elog(DEBUG1, "Auth failure count for user %s is %f, fired by status: %d", username, fail_cnt, status);

	LWLockRelease(pgaf->lock);

	return fail_cnt;
}

static float
save_auth_failure(Port *port, Oid userid)
{
	pgafHashKey key;
	pgafEntry  *entry;
	float fail_cnt = 1;

	/*
	if (port->ssl_in_use)
		fail_cnt = 0.5;
	*/

	Assert(port->user_name != NULL);

	if (fail_max == 0)
		return 0;

	/* Safety check... */
	if (!pgaf || !pgaf_hash)
		return 0;

	/* Set up key for hashtable search */
	key.roleid = userid ;

	/* Lookup the hash table entry with exclusive lock. */
	LWLockAcquire(pgaf->lock, LW_EXCLUSIVE);

	/* Create new entry, if not present */
	entry = (pgafEntry *) hash_search(pgaf_hash, &key, HASH_FIND, NULL);
	if (entry)
	{
		/*
		if (port->ssl_in_use)
			fail_cnt = entry->failure_count + 0.5;
		else
		*/
			fail_cnt = entry->failure_count + 1;

		elog(DEBUG1, "Remove entry in auth failure hash table for user %s", port->user_name);
		hash_search(pgaf_hash, &entry->key, HASH_REMOVE, NULL);
	}
	elog(DEBUG1, "Add new entry in auth failure hash table for user %s (%d, %f)", port->user_name, userid, fail_cnt);

	/* OK to create a new hashtable entry */
	entry = pgaf_entry_alloc(&key, fail_cnt);

	LWLockRelease(pgaf->lock);

	return fail_cnt;
}

static void
remove_auth_failure(const char *username, Oid userid)
{
	pgafHashKey key;

	Assert(username != NULL);

	if (fail_max == 0)
		return;

	/* Safety check... */
	if (!pgaf || !pgaf_hash)
		return;

	/* Set up key for hashtable search */
	key.roleid = userid;

	/* Lookup the hash table entry with exclusive lock. */
	LWLockAcquire(pgaf->lock, LW_EXCLUSIVE);

	elog(DEBUG1, "Remove entry in auth failure hash table for user %s", username);
	hash_search(pgaf_hash, &key, HASH_REMOVE, NULL);

	LWLockRelease(pgaf->lock);
}

#if PG_VERSION_NUM >= 120000
/*
 * Remove a dropped role from the auth failure cache, whatever the settings are.
 * Called once the transaction is committed: must not raise an error.
 */
static void
pgaf_forget_role(Oid roleid)
{
	pgafHashKey key;

	if (!pgaf || !pgaf_hash || !OidIsValid(roleid))
		return;

	key.roleid = roleid;
	LWLockAcquire(pgaf->lock, LW_EXCLUSIVE);
	hash_search(pgaf_hash, &key, HASH_REMOVE, NULL);
	LWLockRelease(pgaf->lock);
}
#endif

PG_FUNCTION_INFO_V1(credcheck_record_auth_failure);

/*
 * Record an authentication failure reported from outside the backend's own
 * ClientAuthentication hook.
 *
 * credcheck can only observe -- through the ClientAuthentication hook -- the
 * authentication attempts that actually reach PostgreSQL. When a connection
 * pooler such as PgBouncer verifies the password itself (auth_query / userlist),
 * a wrong password fails inside the pooler and no client connection is ever made
 * to PostgreSQL, so the hook never fires and credcheck.max_auth_failure cannot
 * count it. This function is the integration point for that case: an edge agent
 * (for instance a fail2ban action watching the pooler log, or the pooler itself)
 * reports each failure here, and credcheck applies exactly the same threshold
 * (credcheck.max_auth_failure) and shared ban state as the in-backend path, so a
 * single max_auth_failure setting governs both direct and pooled connections.
 *
 * Returns the new failure count for the role, or 0 when the feature is disabled,
 * the role is whitelisted, or the role does not exist. It can ban any role, so
 * the extension scripts REVOKE it from PUBLIC: access is controlled by the
 * EXECUTE privilege, which the operator GRANTs to the trusted reporting role
 * only (e.g. the fail2ban database user), so that reporter does not need to be
 * a superuser.
 */
Datum
credcheck_record_auth_failure(PG_FUNCTION_ARGS)
{
	char	*username;
	Oid	 userid;
	pgafHashKey key;
	pgafEntry  *entry;
	float	fail_cnt = 1;

	username = NameStr(*(PG_GETARG_NAME(0)));

	/* Feature disabled or shared state not ready: nothing to record. */
	if (fail_max == 0 || !pgaf || !pgaf_hash)
		PG_RETURN_INT32(0);

	/* Honor the same whitelist as the in-backend hook. */
	if (is_in_whitelist(username, max_auth_whitelist))
		PG_RETURN_INT32(0);

	/* Mirror the hook: unknown roles are ignored. */
	userid = get_role_oid(username, true);
	if (userid == InvalidOid)
		PG_RETURN_INT32(0);

	key.roleid = userid;

	LWLockAcquire(pgaf->lock, LW_EXCLUSIVE);

	entry = (pgafEntry *) hash_search(pgaf_hash, &key, HASH_FIND, NULL);
	if (entry)
	{
		/*
		* Already banned: do not keep incrementing past the threshold, exactly
		* as the hook rejects further attempts before counting them.
		*/
		if (entry->failure_count >= fail_max)
		{
			fail_cnt = entry->failure_count;
			LWLockRelease(pgaf->lock);
			PG_RETURN_INT32((int) fail_cnt);
		}

		fail_cnt = entry->failure_count + 1;
		hash_search(pgaf_hash, &entry->key, HASH_REMOVE, NULL);
	}

	/* (Re)create the entry; pgaf_entry_alloc arms banned_date at the threshold. */
	entry = pgaf_entry_alloc(&key, fail_cnt);

	LWLockRelease(pgaf->lock);

	/*
	 * The cache is full (credcheck.auth_failure_cache_size): the failure was
	 * not recorded, so do not report a count the ban logic will never see.
	 */
	if (entry == NULL)
		PG_RETURN_INT32(0);

	PG_RETURN_INT32((int) fail_cnt);
}

PG_FUNCTION_INFO_V1(credcheck_is_banned);

/*
 * Return true when a role is currently banned for too many authentication
 * failures. Intended to be called from the pooler's auth_query function so that
 * a banned role can be refused at the pooler edge (where the ban would otherwise
 * never be enforced, since a pooler-terminated login never reaches the backend's
 * ClientAuthentication hook). Read-only and cheap; safe to grant to the role the
 * pooler uses for auth_query.
 */
Datum
credcheck_is_banned(PG_FUNCTION_ARGS)
{
	char	*username;
	Oid	 userid;
	pgafHashKey key;
	pgafEntry  *entry;
	bool	banned = false;

	username = NameStr(*(PG_GETARG_NAME(0)));

	if (fail_max == 0 || !pgaf || !pgaf_hash)
		PG_RETURN_BOOL(false);

	/*
	 * Mirror credcheck_max_auth_failure(): a whitelisted role is never
	 * rejected by the hook, even if it still has a failure entry recorded
	 * before it was whitelisted, so it must not be refused at the pooler edge.
	 */
	if (is_in_whitelist(username, max_auth_whitelist))
		PG_RETURN_BOOL(false);

	userid = get_role_oid(username, true);
	if (userid == InvalidOid)
		PG_RETURN_BOOL(false);

	/*
	 * Mirror credcheck_max_auth_failure(): with credcheck.reset_superuser the
	 * hook lifts the ban of the bootstrap superuser at its next login, so the
	 * pooler must let that login through instead of refusing it.
	 */
	if (reset_superuser && userid == BOOTSTRAP_SUPERUSERID)
		PG_RETURN_BOOL(false);

	key.roleid = userid;

	LWLockAcquire(pgaf->lock, LW_SHARED);
	entry = (pgafEntry *) hash_search(pgaf_hash, &key, HASH_FIND, NULL);
	/*
	* A role is banned once its failure count reaches the threshold -- the same
	* condition the ClientAuthentication hook uses to reject a connection. We do
	* not test banned_date here because it is only meaningful at/after the
	* threshold.
	*/
	if (entry && entry->failure_count >= fail_max)
		banned = true;
	LWLockRelease(pgaf->lock);

	PG_RETURN_BOOL(banned);
}


PG_FUNCTION_INFO_V1(pg_banned_role_reset);

/*
 * Reset banned role cache.
 */
Datum
pg_banned_role_reset(PG_FUNCTION_ARGS)
{
	char	*username;
	int	 num_removed = 0;
	HASH_SEQ_STATUS hash_seq;
	pgafEntry  *entry;
	Oid			roleid = InvalidOid;

	/* Safety check... */
	if (!pgaf || !pgaf_hash)
		return 0;

	/* Only superusers can reset the history */
	if (!superuser())
		ereport(ERROR, (errmsg("only superuser can reset banned roles cache")));

	/* Get the username to filter the entries to remove if one specified */
	if (PG_NARGS() > 0)
		username = PG_GETARG_CSTRING(0);
	else
		username = NULL;

	/* the catalogs must not be read while the lock is held */
	if (username != NULL)
		roleid = get_role_oid(username, true);

	/* Lookup the hash table entry with exclusive lock. */
	LWLockAcquire(pgaf->lock, LW_EXCLUSIVE);

	hash_seq_init(&hash_seq, pgaf_hash);

	/* Sequential scan of the hash table to find the entries to remove */
	while ((entry = hash_seq_search(&hash_seq)) != NULL)
	{
		if (username == NULL || entry->key.roleid == roleid)
		{
			hash_search(pgaf_hash, &entry->key, HASH_REMOVE, NULL);
			num_removed++;
		}
	}

	LWLockRelease(pgaf->lock);

	PG_RETURN_INT32(num_removed);
}

PG_FUNCTION_INFO_V1(pg_banned_role);

/*
 * Show list of the banned role
 */
Datum
pg_banned_role(PG_FUNCTION_ARGS)
{
	pg_banned_role_internal(fcinfo);

	return (Datum) 0;
}

/* Common code for all versions of pg_banned_role() */
static void
pg_banned_role_internal(FunctionCallInfo fcinfo)
{
	ReturnSetInfo *rsinfo = (ReturnSetInfo *) fcinfo->resultinfo;
	TupleDesc	tupdesc;
	Tuplestorestate *tupstore;
	MemoryContext per_query_ctx;
	MemoryContext oldcontext;
	HASH_SEQ_STATUS hash_seq;
	pgafEntry  *entry;

	/* Safety check... */
	if (!pgaf || !pgaf_hash)
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("credcheck must be loaded via shared_preload_libraries to use auth failure feature")));

	/* check to see if caller supports us returning a tuplestore */
	if (rsinfo == NULL || !IsA(rsinfo, ReturnSetInfo))
		ereport(ERROR,
				(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
				 errmsg("set-valued function called in context that cannot accept a set")));
	if (!(rsinfo->allowedModes & SFRM_Materialize))
		ereport(ERROR,
				(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
				 errmsg("materialize mode required, but it is not allowed in this context")));

	/* Switch into long-lived context to construct returned data structures */
	per_query_ctx = rsinfo->econtext->ecxt_per_query_memory;
	oldcontext = MemoryContextSwitchTo(per_query_ctx);

	/* Build a tuple descriptor for our result type */
	if (get_call_result_type(fcinfo, NULL, &tupdesc) != TYPEFUNC_COMPOSITE)
		elog(ERROR, "return type must be a row type");

	tupstore = tuplestore_begin_heap(true, false, work_mem);
	rsinfo->returnMode = SFRM_Materialize;
	rsinfo->setResult = tupstore;
	rsinfo->setDesc = tupdesc;

	MemoryContextSwitchTo(oldcontext);

	/*
	 * Get shared lock, iterate over the hashtable entries.
	 *
	 * With a large hash table, we might be holding the lock rather longer
	 * than one could wish.  However, this only blocks creation of new hash
	 * table entries, and the larger the hash table the less likely that is to
	 * be needed.
	 */
	LWLockAcquire(pgaf->lock, LW_SHARED);

	hash_seq_init(&hash_seq, pgaf_hash);
	while ((entry = hash_seq_search(&hash_seq)) != NULL)
	{
		Datum	   values[PG_BANNED_ROLE_COLS];
		bool	    nulls[PG_BANNED_ROLE_COLS];
		int	     i = 0;

		memset(values, 0, sizeof(values));
		memset(nulls, 0, sizeof(nulls));

		values[i++] = ObjectIdGetDatum(entry->key.roleid);
#if PG_VERSION_NUM >= 190000
		values[i++] = UInt8GetDatum(entry->failure_count);
#else
		values[i++] = Int8GetDatum(entry->failure_count);
#endif
		if (entry->banned_date)
			values[i++] = TimestampTzGetDatum(entry->banned_date);
		else
			nulls[i++] = true;

		tuplestore_putvalues(tupstore, tupdesc, values, nulls);
	}

	/* clean up and return the tuplestore */
	LWLockRelease(pgaf->lock);
}

/*
 * Is the plan the one of the statement sent by the client? With the extended
 * protocol debug_query_string is a copy of the source text, and fix_log() may
 * have replaced it by a copy with the passwords masked.
 */
static bool
is_client_query(const char *source)
{
	char	   *masked;
	bool		same;

	if (source == NULL || debug_query_string == NULL)
		return false;
	if (source == debug_query_string || strcmp(source, debug_query_string) == 0)
		return true;
	if (strlen(source) != strlen(debug_query_string) || !query_has_password(source))
		return false;

	masked = pstrdup(source);
	mask_passwords(masked);
	same = (strcmp(masked, debug_query_string) == 0);
	pfree(masked);

	return same;
}

static void
cc_ExecutorStart(QueryDesc *queryDesc, int eflags)
{
	elog(DEBUG1, "cc_ExecutorStart()");

	if (MyProcPort != NULL && NOT_IN_PARALLEL_WORKER)
	{
		/*
		 * When first login we don't allow anything else than password change.
		 * This rule is also checked in the ProcessUtility hook because we need
		 * to allow the ALTER ROLE command to change the password. We must allow
		 * SELECT CURRENT_USER which is sent by the \passwd command before
		 * password change.
		 */
		if (debug_query_string != NULL && strcmp(debug_query_string, "SELECT CURRENT_USER") != 0)
		{
			if (!is_in_whitelist(MyProcPort->user_name, username_whitelist))
			{
				if (queryDesc->operation != CMD_UTILITY && force_change_password)
						ereport(ERROR,
							(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
								errmsg(gettext_noop("you must change your password first."))));
			}
		}
	}

	/*
	 * Remember the last executed query for the lastlog view: only a statement
	 * sent by the client, not those executed by a function through SPI.
	 */
	if (lastlog_enabled && lastlog_track_query && ll_utility_depth == 0
		&& is_client_query(queryDesc->sourceText))
		lastlog_track_last_query(queryDesc->sourceText,
								 queryDesc->plannedstmt->stmt_location,
								 queryDesc->plannedstmt->stmt_len);

	/* Continue the normal behavior */
	if (prev_ExecutorStart)
		prev_ExecutorStart(queryDesc, eflags);
	else
		standard_ExecutorStart(queryDesc, eflags);

	elog(DEBUG1, "End of cc_ExecutorStart()");
}

/*
 * The function call sub-protocol (fastpath, PQfn() in libpq) executes a
 * function without going through ProcessUtility or ExecutorStart, and without
 * query string. Block it too when a password change is forced, otherwise any
 * function that can read data could be called.
 *
 * There is no hook for the message itself but the server reports the execution
 * of the function here. The call is recognized by the absence of query string
 * and of error context: the functions executed by a login event trigger, which
 * have no query string either and must be allowed, are called from a PL or SPI
 * that has set an error context.
 */
static void
cc_object_access(ObjectAccessType access, Oid classId, Oid objectId,
				 int subId, void *arg)
{
	if (prev_object_access_hook)
		prev_object_access_hook(access, classId, objectId, subId, arg);

	if (access == OAT_FUNCTION_EXECUTE && force_change_password
		&& MyProcPort != NULL && NOT_IN_PARALLEL_WORKER
		&& debug_query_string == NULL && error_context_stack == NULL
		&& !is_in_whitelist(MyProcPort->user_name, username_whitelist))
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION),
				 errmsg(gettext_noop("you must change your password first."))));
}

/*
 * Lift the forced password change of the session when the transaction that
 * changed the password commits. Done through the GUC machinery in the
 * pre-commit phase, so that the flag comes back if the commit fails.
 */
static void
fc_xact_callback(XactEvent event, void *arg)
{
	switch (event)
	{
		case XACT_EVENT_PRE_COMMIT:
			if (fc_lift_nestlevel > 0)
				(void) set_config_option("credcheck_internal.force_change_password",
										 "off", PGC_SUSET, PGC_S_SESSION,
										 GUC_ACTION_SET, true, 0, false);
			fc_lift_nestlevel = 0;
			break;
		case XACT_EVENT_PARALLEL_PRE_COMMIT:
		case XACT_EVENT_PRE_PREPARE:
			break;
		default:
			/* commit, abort or prepare done */
			fc_lift_nestlevel = 0;
			break;
	}
}

/* Follow the subtransaction that has done the forced password change. */
static void
fc_subxact_callback(SubXactEvent event, SubTransactionId mySubid,
					SubTransactionId parentSubid, void *arg)
{
	int			level = GetCurrentTransactionNestLevel();

	if (fc_lift_nestlevel < level)
		return;

	if (event == SUBXACT_EVENT_COMMIT_SUB)
		fc_lift_nestlevel = level - 1;
	else if (event == SUBXACT_EVENT_ABORT_SUB)
		fc_lift_nestlevel = 0;
}

static void
set_force_change_password(Oid databaseid, Oid roleid, char *valuestr)
{
	bool need_priv_escalation = !superuser(); /* we might be a SU */
	Oid     save_userid;
	int     save_sec_context;
	HeapTuple	tuple;
	Relation	rel;
	ScanKeyData scankey[2];
	SysScanDesc scan;

	if (roleid == InvalidOid)
		return;

	/* The setting reseet must be done as SU */
	if (need_priv_escalation)
	{
		/* Get current user's Oid and security context */
		GetUserIdAndSecContext(&save_userid, &save_sec_context);
		/* Become superuser */
		SetUserIdAndSecContext(BOOTSTRAP_SUPERUSERID, save_sec_context
							| SECURITY_LOCAL_USERID_CHANGE
							| SECURITY_RESTRICTED_OPERATION);
	}

	/* Get the old tuple, if any. */
	rel = table_open(DbRoleSettingRelationId, RowExclusiveLock);
	ScanKeyInit(&scankey[0],
				Anum_pg_db_role_setting_setdatabase,
				BTEqualStrategyNumber, F_OIDEQ,
				ObjectIdGetDatum(databaseid));
	ScanKeyInit(&scankey[1],
				Anum_pg_db_role_setting_setrole,
				BTEqualStrategyNumber, F_OIDEQ,
				ObjectIdGetDatum(roleid));
	scan = systable_beginscan(rel, DbRoleSettingDatidRolidIndexId, true,
							  NULL, 2, scankey);
	tuple = systable_getnext(scan);

	if (HeapTupleIsValid(tuple))
	{
		Datum		repl_val[Natts_pg_db_role_setting];
		bool		repl_null[Natts_pg_db_role_setting];
		bool		repl_repl[Natts_pg_db_role_setting];
		HeapTuple	newtuple;
		Datum		datum;
		bool		isnull;
		ArrayType  *a;

		memset(repl_repl, false, sizeof(repl_repl));
		repl_repl[Anum_pg_db_role_setting_setconfig - 1] = true;
		repl_null[Anum_pg_db_role_setting_setconfig - 1] = false;

		/* Extract old value of setconfig */
		datum = heap_getattr(tuple, Anum_pg_db_role_setting_setconfig,
							 RelationGetDescr(rel), &isnull);
		a = isnull ? NULL : DatumGetArrayTypeP(datum);

		/* Update (valuestr is NULL in RESET cases) */
		if (valuestr)
			a = GUCArrayAdd(a, "credcheck_internal.force_change_password", valuestr);
		else
			a = GUCArrayDelete(a,  "credcheck_internal.force_change_password");

		if (a)
		{
			repl_val[Anum_pg_db_role_setting_setconfig - 1] =
				PointerGetDatum(a);

			newtuple = heap_modify_tuple(tuple, RelationGetDescr(rel),
										 repl_val, repl_null, repl_repl);
			CatalogTupleUpdate(rel, &tuple->t_self, newtuple);
		}
		else
			CatalogTupleDelete(rel, &tuple->t_self);
	}
	else if (valuestr)
	{
		/* non-null valuestr means it's not RESET, so insert a new tuple */
		HeapTuple	newtuple;
		Datum	   values[Natts_pg_db_role_setting];
		bool	    nulls[Natts_pg_db_role_setting];
		ArrayType  *a;

		memset(nulls, false, sizeof(nulls));

		a = GUCArrayAdd(NULL, "credcheck_internal.force_change_password", valuestr);

		values[Anum_pg_db_role_setting_setdatabase - 1] = ObjectIdGetDatum(databaseid);
		values[Anum_pg_db_role_setting_setrole - 1] = ObjectIdGetDatum(roleid);
		values[Anum_pg_db_role_setting_setconfig - 1] = PointerGetDatum(a);
		newtuple = heap_form_tuple(RelationGetDescr(rel), values, nulls);

		CatalogTupleInsert(rel, newtuple);
	}

	systable_endscan(scan);

	/* Close pg_db_role_setting, but keep lock till commit */
	table_close(rel, NoLock);

	/* Restore user's privileges */
	if (need_priv_escalation)
		SetUserIdAndSecContext(save_userid, save_sec_context);

}

