/*
 * A SQLite VFS that wraps the default one and reports, to the power-cut model, every sync of a file,
 * every delete, and which files SQLite syncs the directory of after their first sync (a new journal,
 * as SQLite's unix VFS does). The reports run after the real call succeeded.
 */
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>
#include "vfs.h"

extern void crashcheckVFSEvent(int kind, char *path, int flag);

static sqlite3_vfs *real_vfs;
static sqlite3_vfs shim_vfs;

typedef struct shim_file {
  sqlite3_file base;
  char *path;
  int dirsync; /* sync the directory after the first sync, as the unix VFS does for new journals */
  sqlite3_file *real;
} shim_file;

static int shim_close(sqlite3_file *f) {
  shim_file *s = (shim_file *)f;
  int rc = s->real->pMethods ? s->real->pMethods->xClose(s->real) : SQLITE_OK;
  free(s->path);
  s->path = 0;
  return rc;
}
static int shim_read(sqlite3_file *f, void *b, int n, sqlite3_int64 o) {
  shim_file *s = (shim_file *)f;
  return s->real->pMethods->xRead(s->real, b, n, o);
}
static int shim_write(sqlite3_file *f, const void *b, int n, sqlite3_int64 o) {
  shim_file *s = (shim_file *)f;
  return s->real->pMethods->xWrite(s->real, b, n, o);
}
static int shim_truncate(sqlite3_file *f, sqlite3_int64 n) {
  shim_file *s = (shim_file *)f;
  return s->real->pMethods->xTruncate(s->real, n);
}
static int shim_sync(sqlite3_file *f, int flags) {
  shim_file *s = (shim_file *)f;
  int rc = s->real->pMethods->xSync(s->real, flags);
  if (rc == SQLITE_OK && s->path) {
    crashcheckVFSEvent(CRASHCHECK_SYNC, s->path, s->dirsync);
    s->dirsync = 0;
  }
  return rc;
}
static int shim_size(sqlite3_file *f, sqlite3_int64 *n) {
  shim_file *s = (shim_file *)f;
  return s->real->pMethods->xFileSize(s->real, n);
}
static int shim_lock(sqlite3_file *f, int l) {
  shim_file *s = (shim_file *)f;
  return s->real->pMethods->xLock(s->real, l);
}
static int shim_unlock(sqlite3_file *f, int l) {
  shim_file *s = (shim_file *)f;
  return s->real->pMethods->xUnlock(s->real, l);
}
static int shim_check(sqlite3_file *f, int *r) {
  shim_file *s = (shim_file *)f;
  return s->real->pMethods->xCheckReservedLock(s->real, r);
}
static int shim_control(sqlite3_file *f, int op, void *a) {
  shim_file *s = (shim_file *)f;
  return s->real->pMethods->xFileControl(s->real, op, a);
}
static int shim_sector(sqlite3_file *f) {
  shim_file *s = (shim_file *)f;
  return s->real->pMethods->xSectorSize(s->real);
}
static int shim_device(sqlite3_file *f) {
  shim_file *s = (shim_file *)f;
  return s->real->pMethods->xDeviceCharacteristics(s->real);
}

/* Version 1 methods only: no shared memory, no memory mapping, so every byte goes through xWrite. */
static const sqlite3_io_methods shim_methods = {
  1, shim_close, shim_read, shim_write, shim_truncate, shim_sync, shim_size,
  shim_lock, shim_unlock, shim_check, shim_control, shim_sector, shim_device,
};

static int shim_open(sqlite3_vfs *v, const char *name, sqlite3_file *f, int flags, int *out) {
  shim_file *s = (shim_file *)f;
  int rc;
  (void)v;
  memset(s, 0, sizeof(*s));
  s->real = (sqlite3_file *)&s[1];
  rc = real_vfs->xOpen(real_vfs, name, s->real, flags, out);
  if (rc != SQLITE_OK) {
    return rc;
  }
  if (name) {
    s->path = strdup(name);
    if (!s->path) {
      s->real->pMethods->xClose(s->real);
      return SQLITE_NOMEM;
    }
  }
  s->dirsync = (flags & SQLITE_OPEN_CREATE) &&
               (flags & (SQLITE_OPEN_MAIN_JOURNAL | SQLITE_OPEN_SUPER_JOURNAL | SQLITE_OPEN_WAL));
  s->base.pMethods = &shim_methods;
  return SQLITE_OK;
}

static int shim_delete(sqlite3_vfs *v, const char *name, int syncDir) {
  int rc;
  (void)v;
  rc = real_vfs->xDelete(real_vfs, name, syncDir);
  if (rc == SQLITE_OK) {
    crashcheckVFSEvent(CRASHCHECK_DELETE, (char *)name, syncDir);
  }
  return rc;
}

int crashcheck_register_vfs(void) {
  int rc = sqlite3_initialize();
  if (rc != SQLITE_OK) {
    return rc;
  }
  real_vfs = sqlite3_vfs_find(0);
  if (!real_vfs) {
    return SQLITE_ERROR;
  }
  shim_vfs = *real_vfs;
  shim_vfs.zName = "crashcheck";
  shim_vfs.szOsFile = (int)sizeof(shim_file) + real_vfs->szOsFile;
  shim_vfs.xOpen = shim_open;
  shim_vfs.xDelete = shim_delete;
  return sqlite3_vfs_register(&shim_vfs, 1);
}
