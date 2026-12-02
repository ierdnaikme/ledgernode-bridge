//go:build libsqlite3

/*
 * SQLite auto-extension that keys a connection inside sqlite3_open_v2, before any statement runs.
 *
 * github.com/mattn/go-sqlite3 executes `PRAGMA busy_timeout`, `PRAGMA locking_mode`, and
 * `PRAGMA synchronous` unconditionally after sqlite3_open_v2 and before its ConnectHook. On an
 * existing encrypted database those statements read page one, so they fail with SQLITE_NOTADB
 * before a hook could supply the key. An auto-extension is the earliest documented point at which
 * a connection can be keyed, so the key is applied there instead.
 *
 * All policy lives in Go: this file only forwards the new connection.
 */

#define SQLITE_HAS_CODEC 1

#include <sqlite3.h>

#include "_cgo_export.h"
#include "autokey.h"

static int ln_sqlcipher_autokey_entry(sqlite3 *db, char **pzErrMsg,
                                      const struct sqlite3_api_routines *pApi) {
  (void)pzErrMsg;
  (void)pApi;

  return lnSQLCipherAutoKey(db);
}

int ln_sqlcipher_register_autokey(void) {
  return sqlite3_auto_extension((void (*)(void))ln_sqlcipher_autokey_entry);
}
