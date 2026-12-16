# Third-party notices

The `lnbridge` binary statically links the native libraries and Go modules below, and their
licences travel with every copy of it. The image carries this file, the exact licence texts of the
native libraries and of Go, and the licence texts of every linked Go module in
`/usr/share/doc/lnbridge/`.

The native versions and source checksums are pinned in
[`scripts/sqlcipher-pins.env`](scripts/sqlcipher-pins.env) and built by
[`scripts/build-sqlcipher.sh`](scripts/build-sqlcipher.sh). The Go toolchain image is pinned by
digest in the `Dockerfile`, and the Go modules by `go.mod` and `go.sum`. Bridge itself is released
under the [MIT License](LICENSE).

## SQLCipher 4.17.0 (Community Edition)

<https://www.zetetic.net/sqlcipher/>, <https://www.zetetic.net/sqlcipher/license/>

SQLCipher Community Edition is distributed under the BSD 3-Clause licence. Bridge uses the Community
Edition and makes no FIPS claim.

```text
Copyright (c) 2025, ZETETIC LLC
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:
    * Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above copyright
      notice, this list of conditions and the following disclaimer in the
      documentation and/or other materials provided with the distribution.
    * Neither the name of the ZETETIC LLC nor the
      names of its contributors may be used to endorse or promote products
      derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY ZETETIC LLC ''AS IS'' AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL ZETETIC LLC BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

SQLCipher embeds SQLite, which its authors dedicated to the public domain.

## OpenSSL 3.5.7

<https://www.openssl.org/>, SQLCipher's cryptographic provider.

OpenSSL 3 is distributed under the Apache License, Version 2.0. The licence file of the pinned
source archive is [`licenses/OpenSSL-3.5.7-LICENSE.txt`](licenses/OpenSSL-3.5.7-LICENSE.txt), in
this repository and in the image; `scripts/build-sqlcipher.sh` stops if it differs from the
archive's.

```text
Copyright (c) 1998-2026 The OpenSSL Project Authors
Copyright (c) 1995-1998 Eric A. Young, Tim J. Hudson

Licensed under the Apache License 2.0 (the "License"). You may not use this
file except in compliance with the License. You can obtain a copy in the file
LICENSE in the source distribution or at https://www.openssl.org/source/license.html
```

## Go standard library and runtime

<https://go.dev/>, BSD 3-Clause. The binary includes Go's runtime and standard library, which have
no module entry, so the image build copies the `LICENSE` of the pinned Go toolchain to
`/usr/share/doc/lnbridge/licenses/Go-<version>-LICENSE.txt`.

## Go modules

The release binary links these modules (`go.mod` has their versions):

| Module | Licence |
|---|---|
| `github.com/mattn/go-sqlite3` | MIT; built with the `libsqlite3` tag, so it links the SQLCipher above instead of its own SQLite |
| `github.com/cloudflare/circl` | BSD 3-Clause |
| `github.com/skip2/go-qrcode` | MIT |
| `golang.org/x/crypto`, `golang.org/x/sys`, `golang.org/x/term`, `golang.org/x/text` | BSD 3-Clause, with Google's patent grant |

The image build runs [`scripts/collect-go-licenses.sh`](scripts/collect-go-licenses.sh), which lists
the modules the release binary actually links, copies each one's licence, copying, notice and patent
files to `/usr/share/doc/lnbridge/go-modules/<module>@<version>/`, writes `MODULES.txt`, and stops the
build if a linked module has no licence text.
