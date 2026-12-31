# Third-Party Licenses & Notices

PocketSec (`com.aucorp.pocketsec`) itself is licensed under the MIT License (Copyright (c) 2026 Ali Uçar). See the repository `LICENSE` file for the full PocketSec license text.

This document lists all third-party native binaries redistributed inside the PocketSec APK, Android and Kotlin application dependencies compiled into the APK, and the legal notice for security modules downloaded at runtime.

## 1. Bundled Native Binaries (Redistributed Inside the APK)

To support Android 10+ W^X execution without root privileges, PocketSec bundles three SHA-256 verified third-party native ELF components provisioned from official Termux packages via `scripts/fetch_proot_binaries.sh` into `app/src/main/jniLibs/<abi>/` (`arm64-v8a` and `armeabi-v7a`), plus PocketSec's own first-party POSIX PTY JNI helper (`libpocketsec_pty.so`, compiled from `app/src/main/cpp/pocketsec_pty.c` under PocketSec's MIT License).

### PRoot (`libproot.so`, `libproot_loader.so`, and optional `libproot_loader32.so` if provisioned)

- Version bundled: `5.1.107.107` (Termux packages `proot_5.1.107.107_aarch64.deb` and `proot_5.1.107.107_arm.deb`)
- License: GPL-2.0-or-later (GNU General Public License v2.0 or later)
- Copyright: Copyright (C) STMicroelectronics (Cédric Vincent, Rémi Duraffort, Christophe Guillon, Yves Janin, et al.) and Termux contributors.
- Termux package recipe: https://github.com/termux/termux-packages/tree/master/packages/proot
- Corresponding source archive (`v5.1.107.107`): https://github.com/termux/proot/archive/v5.1.107.107.zip
- Termux PRoot repository: https://github.com/termux/proot
- Upstream PRoot repository: https://github.com/proot-me/proot
- Bundled offline license text: `licenses/GPL-2.0.txt` (online: https://www.gnu.org/licenses/old-licenses/gpl-2.0.html)

Notice: PRoot is free software; you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation; either version 2 of the License, or (at your option) any later version. PRoot is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. PocketSec invokes PRoot strictly as a separate OS process via `ProcessBuilder` and provides the corresponding source links above along with the build and packaging workflow in `scripts/fetch_proot_binaries.sh` and `docs/PROOT_PROVISIONING.md`.

### talloc (`libtalloc.so`)

- Version bundled: `2.6.0` (Termux packages `libtalloc_2.6.0_aarch64.deb` and `libtalloc_2.6.0_arm.deb`)
- License: LGPL-3.0-or-later (GNU Lesser General Public License v3.0 or later)
- Copyright: Copyright (C) Andrew Tridgell 2004-2005; Copyright (C) Stefan Metzmacher 2006; Samba Team contributors.
- Termux package recipe: https://github.com/termux/termux-packages/tree/master/packages/libtalloc
- Corresponding source archive (`2.6.0`): https://www.samba.org/ftp/talloc/talloc-2.6.0.tar.gz
- Upstream talloc homepage & repository: https://talloc.samba.org/ (https://github.com/samba-team/samba/tree/master/lib/talloc)
- Bundled offline license texts: `licenses/LGPL-3.0.txt` and `licenses/GPL-3.0.txt` (online: https://www.gnu.org/licenses/lgpl-3.0.html and https://www.gnu.org/licenses/gpl-3.0.html)

Notice: talloc is free software; you can redistribute it and/or modify it under the terms of the GNU Lesser General Public License as published by the Free Software Foundation; either version 3 of the License, or (at your option) any later version. talloc is dynamically linked as a shared library (`libtalloc.so`, SONAME rewritten via `patchelf` without altering functionality) alongside `libproot.so`.

### libandroid-shmem (`libandroid-shmem.so`)

- Version bundled: `0.7` (Termux packages `libandroid-shmem_0.7_aarch64.deb` and `libandroid-shmem_0.7_arm.deb`)
- License: BSD-3-Clause
- Copyright: Copyright (c) 2013, Sergii Pylypenko; Copyright (c) 2017, Fredrik Fornwall.
- Termux package recipe: https://github.com/termux/termux-packages/tree/master/packages/libandroid-shmem
- Corresponding source archive (`v0.7`): https://github.com/termux/libandroid-shmem/archive/refs/tags/v0.7.tar.gz
- Upstream repository: https://github.com/termux/libandroid-shmem

```text
Copyright (c) 2013, Sergii Pylypenko
Copyright (c) 2017, Fredrik Fornwall
All rights reserved.

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:

* Redistributions of source code must retain the above copyright notice, this
  list of conditions and the following disclaimer.

* Redistributions in binary form must reproduce the above copyright notice, this
  list of conditions and the following disclaimer in the documentation and/or
  other materials provided with the distribution.

* Neither the name of the {organization} nor the names of its
  contributors may be used to endorse or promote products derived from
  this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## 2. Android / Kotlin Application Dependencies

The following libraries declared in `app/build.gradle.kts` and `gradle/libs.versions.toml` are compiled into the PocketSec Android application under the Apache License, Version 2.0 (Apache-2.0):

| Library | Artifact / Version | License | Upstream |
| --- | --- | --- | --- |
| AndroidX Core KTX | `androidx.core:core-ktx:1.20.0` | Apache-2.0 | https://developer.android.com/jetpack/androidx/releases/core |
| AndroidX Lifecycle Runtime KTX & Compose | `androidx.lifecycle:lifecycle-runtime-ktx:2.8.7`, `lifecycle-runtime-compose:2.8.7` | Apache-2.0 | https://developer.android.com/jetpack/androidx/releases/lifecycle |
| AndroidX Activity Compose | `androidx.activity:activity-compose:1.9.3` | Apache-2.0 | https://developer.android.com/jetpack/androidx/releases/activity |
| Jetpack Compose (UI, Graphics, Preview, Material 3, Icons Core) | `androidx.compose:compose-bom:2026.12.00` | Apache-2.0 | https://developer.android.com/jetpack/androidx/releases/compose |
| AndroidX Graphics Path (`libandroidx.graphics.path.so`, transitive via Compose UI) | `androidx.graphics:graphics-path` | Apache-2.0 | https://developer.android.com/jetpack/androidx/releases/graphics |
| Kotlin Standard Library | `org.jetbrains.kotlin` `2.5.0` | Apache-2.0 | https://github.com/JetBrains/kotlin |
| Kotlinx Serialization JSON | `org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0` | Apache-2.0 | https://github.com/Kotlin/kotlinx.serialization |
| Kotlinx Coroutines (Core & Android) | `org.jetbrains.kotlinx:kotlinx-coroutines-core:1.11.0`, `kotlinx-coroutines-android:1.11.0` | Apache-2.0 | https://github.com/Kotlin/kotlinx.coroutines |
| Apache Commons Compress | `org.apache.commons:commons-compress:1.28.0` | Apache-2.0 | https://commons.apache.org/proper/commons-compress/ |

Bundled offline Apache License 2.0 full text: `licenses/Apache-2.0.txt` (online: https://www.apache.org/licenses/LICENSE-2.0)

Note on verbatim notices: The BSD-3-Clause text above for `libandroid-shmem` is preserved verbatim from upstream `termux/libandroid-shmem` `v0.7` `LICENSE` (including its `{organization}` clause). Full verbatim copies of `GPL-2.0.txt`, `LGPL-3.0.txt`, `GPL-3.0.txt`, and `Apache-2.0.txt` are bundled offline in both repository `licenses/` and APK `assets/licenses/` and can be viewed offline inside the PocketSec app.

## 3. Runtime-Downloaded Modules & Trademark Notice

None of the 30 security, CTF, and resource modules listed in the PocketSec catalog (`nmap`, `dig`, `whois`, `netcat`, `ffuf`, `curl`, `sqlmap`, `mariadb`, `ssh`, `smbclient`, `john`, `exiftool`, `strings`, `radare2`, `ctf-mini-wordlists`, `hydra`, `nikto`, `aircrack-ng`, `sslscan`, `tcpdump`, `subfinder`, `searchsploit`, `sqlite3`, `psql`, `sftp`, `redis-cli`, `socat`, `penelope`, `nuclei`, `nuclei-templates`) nor the Alpine Linux `3.21.10` `minirootfs` are bundled inside the PocketSec APK.

When a user explicitly chooses to install the Alpine runtime or an individual module, PocketSec downloads it at runtime directly from official upstream sources (Alpine Linux 3.21 repositories, Debian mirrors, official GitHub Releases, official GitLab Exploit-DB repository, or PyPI) into app-private storage. Each downloaded tool remains governed strictly by its own upstream open-source license, whose verified SPDX identifier and official upstream links are declared in each module manifest and displayed dynamically below in the PocketSec app.

Trademark & Independence Notice: PocketSec is an independent open-source interface and is not affiliated with, endorsed by, or sponsored by any of the listed upstream security tool projects, Nmap Software LLC, Alpine Linux, Debian, Termux, or any other third-party rights holders. All product names, logos, and trademarks are the property of their respective owners.
