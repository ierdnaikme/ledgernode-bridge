#ifndef CRASHCHECK_VFS_H
#define CRASHCHECK_VFS_H

#define CRASHCHECK_SYNC 1
#define CRASHCHECK_DELETE 2

/* Registers the reporting VFS as SQLite's default. Returns an SQLite result code. */
int crashcheck_register_vfs(void);

#endif
