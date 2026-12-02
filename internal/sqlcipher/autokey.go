//go:build libsqlite3

package sqlcipher

/*
// SQLCipher only declares the codec API when SQLITE_HAS_CODEC is defined, which is also the flag
// the pinned library is compiled with. Defining it here keeps the header and the archive in step.
#define SQLITE_HAS_CODEC 1
#include <stdlib.h>
#include <sqlite3.h>
#include "autokey.h"
*/
import "C"

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"unsafe"
)

// armed is the key this package is currently opening a database with. The extension is
// process-global and therefore also runs for connections this package did not create, possibly on
// another goroutine, so the state is published atomically rather than under the open lock: the lock
// is not reentrant and the callback runs inside the call that holds it.
type armedKey struct {
	material []byte
	path     string
}

// The formatted material is armed only for the duration of one sqlite3_open_v2 call. It never
// enters a DSN, a SQL statement, or a package-level cache that outlives the open; SQLCipher copies
// it into the keyed connection's protected context.
var (
	openMutex    sync.Mutex
	armed        atomic.Pointer[armedKey]
	registerOnce sync.Once
	registerErr  error
)

// mainSchema names the primary database of a connection.
var mainSchema = C.CString("main")

// memorySecurityStatement runs before the key so SQLCipher applies its hardened allocator to the
// key material it is about to derive. It reads no page, so it is safe on an unkeyed connection.
var memorySecurityStatement = C.CString("PRAGMA cipher_memory_security = ON")

// registerAutoKey installs the auto-extension once per process.
func registerAutoKey() error {
	registerOnce.Do(func() {
		if code := C.ln_sqlcipher_register_autokey(); code != C.SQLITE_OK {
			registerErr = fmt.Errorf("register sqlcipher auto-extension: sqlite result %d", int(code))
		}
	})

	return registerErr
}

// withArmedKey runs open while key is available to the auto-extension for exactly path. SQLCipher's
// C key API applies the same interpretation rules as PRAGMA key: passing 32 bytes directly would
// treat them as a binary passphrase and run PBKDF2. The x'<64 hex>' representation selects exact
// 32-byte raw-key mode without constructing a SQL statement or putting the key in a DSN.
//
// The lock is held for the whole open so two pools can never arm different keys at the same time.
func withArmedKey(key []byte, path string, open func() error) error {
	if len(key) != KeySize {
		return errors.New("refusing to arm a key of the wrong size")
	}
	var raw [KeySize]byte
	copy(raw[:], key)
	material := rawKeyLiteral(raw)
	defer wipe(material)

	return withArmedKeyMaterial(material, path, open)
}

// rawKeyLiteral formats a key as SQLCipher's exact x'<64 lowercase hex>' raw-key representation.
//
// Both the C key API and PRAGMA key apply the same interpretation rules: passing the 32 binary
// bytes would be a passphrase and would run PBKDF2 again, producing a different key. Callers wipe
// the returned slice.
func rawKeyLiteral(key [KeySize]byte) []byte {
	material := make([]byte, 2+hex.EncodedLen(len(key))+1)
	material[0] = 'x'
	material[1] = '\''
	hex.Encode(material[2:len(material)-1], key[:])
	material[len(material)-1] = '\''

	return material
}

// withArmedKeyMaterial is the narrow low-level boundary used by withArmedKey and its raw-key
// interoperability test. Production callers must always use withArmedKey.
func withArmedKeyMaterial(material []byte, path string, open func() error) error {
	if len(material) == 0 {
		return errors.New("refusing to arm empty key material")
	}
	if path == "" {
		return errors.New("refusing to arm a key without a database path")
	}
	openMutex.Lock()
	armed.Store(&armedKey{material: material, path: path})
	defer func() {
		armed.Store(nil)
		openMutex.Unlock()
	}()

	return open()
}

// lnSQLCipherAutoKey keys one freshly opened connection.
//
// It runs inside sqlite3_open_v2 for every connection this process opens, including connections
// this package did not create. With no key armed it does nothing and returns SQLITE_OK, so an
// unrelated plaintext database still opens normally.
//
//export lnSQLCipherAutoKey
func lnSQLCipherAutoKey(db *C.sqlite3) C.int {
	current := armed.Load()
	if current == nil || len(current.material) == 0 {
		return C.SQLITE_OK
	}
	// Key only the database this package is opening right now. A connection opened elsewhere in the
	// process keeps whatever behavior it already had, and a mismatch on our own open leaves the
	// connection unkeyed, which the cipher assertions then reject.
	//
	// SQLite reports the symlink-resolved absolute filename, which need not match the caller's text,
	// so the two are compared by file identity instead of by string.
	if !sameDatabaseFile(C.GoString(C.sqlite3_db_filename(db, mainSchema)), current.path) {
		return C.SQLITE_OK
	}
	if code := C.sqlite3_exec(db, memorySecurityStatement, nil, nil, nil); code != C.SQLITE_OK {
		return code
	}

	return C.sqlite3_key_v2(db, mainSchema, unsafe.Pointer(&current.material[0]), C.int(len(current.material)))
}

// sameDatabaseFile reports whether two filenames name the same file on disk. sqlite3_open_v2 has
// already created the file by the time an auto-extension runs, so both sides can be stated.
func sameDatabaseFile(reported, armed string) bool {
	if reported == "" || armed == "" {
		return false
	}
	reportedInfo, err := os.Stat(reported)
	if err != nil {
		return false
	}
	armedInfo, err := os.Stat(armed)
	if err != nil {
		return false
	}

	return os.SameFile(reportedInfo, armedInfo)
}
