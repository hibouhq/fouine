# Third-party notices

This file covers material from other projects that is distributed inside
`fouine`: the secret detector catalogue in
[`rules/secrets/H-SEC-catalog.yaml`](rules/secrets/H-SEC-catalog.yaml), which is
compiled into the binary and into every rule pack built from `rules/`.

Rust dependency licences are not listed here; they are checked by `cargo deny`
(see `deny.toml`).

Keep this file with any copy of the `fouine` binary, of `rules/`, or of a
compiled `.rpack`.

## Secret detector catalogue

The catalogue was converted from `mongodb/kingfisher` v2.22.0, which bundles
three upstream rule sets. It is licensed `Apache-2.0 AND MIT`.

| Upstream | Rule file | Licence | Copyright |
|---|---|---|---|
| [Kingfisher](https://github.com/mongodb/kingfisher) | `kingfisher.yml` | Apache-2.0 | MongoDB, Inc. |
| [Betterleaks](https://github.com/betterleaks/betterleaks) | `betterleaks.yml` | MIT | Zachary Rice |
| [OSV-SCALIBR](https://github.com/google/osv-scalibr) (Veles) | `veles.yml` | Apache-2.0 | Google LLC |

The Apache License 2.0 text is in [`rules/LICENSE`](rules/LICENSE).

### Kingfisher

NOTICE file of `mongodb/kingfisher` v2.22.0, reproduced as required by section
4(d) of the Apache License:

```text
NOTICE file corresponding to Section 4 (d) of the Apache License, Version 2.0

This file contains manual attributions for incorporated or derived source
material. Rust dependency notices are generated separately in
THIRD_PARTY_NOTICES.

--------------------------------------------------------------------
Notices for Kingfisher
--------------------------------------------------------------------
Copyright 2025-2026 MongoDB, Inc.
https://www.mongodb.com

Source repository: https://github.com/mongodb/kingfisher

--------------------------------------------------------------------
tokei language-detection data
--------------------------------------------------------------------
The extension-to-language-name catalog in kingfisher-core is derived from
Tokei 14.0.0, Copyright (c) 2016 Erin Power, under the MIT license.
https://github.com/XAMPPRocky/tokei/tree/v14.0.0
The complete license is preserved in crates/kingfisher-core/data/tokei-LICENSE-MIT.


--------------------------------------------------------------------
Nosey Parker
--------------------------------------------------------------------
Copyright 2022 Praetorian Security, Inc <https://praetorian.com>.

This product includes software derived from the Nosey Parker project
developed by Praetorian Security, Inc:

    https://github.com/praetorian-inc/noseyparker

Kingfisher's scanning engine and architecture derive from Nosey Parker.
Nosey Parker no longer supplies Kingfisher's candidate detector catalog;
Kingfisher's candidate detector catalog is sourced from Betterleaks and selected
Veles detectors (see below).

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

--------------------------------------------------------------------
Built-in rules
--------------------------------------------------------------------
The token-efficiency helper also includes an unchanged Betterleaks subset of
wordfreq data, Copyright 2022 Robyn Speer, under CC-BY-SA-4.0. The data's separate
license and corpus attribution are retained in
crates/kingfisher-rules/data/wordfreq-LICENSE.txt and wordfreq-NOTICE.md, and in
the generated rule notices. The Rust source retains its existing license.

Kingfisher's candidate detector catalog is sourced from Betterleaks and selected
Veles detectors in OSV-SCALIBR. A maintainer tool converts pinned upstream sources
into the bundled catalog; Kingfisher modifies the imported rules with operational
validation, filtering, access-map, and revocation behavior. Exact upstream inputs,
license texts, source headers, and provenance are preserved in
crates/kingfisher-rules/generated/.

Veles / OSV-SCALIBR
https://github.com/google/osv-scalibr
Copyright 2025-2026 Google LLC
Licensed under the Apache License, Version 2.0; see LICENSE.

Betterleaks
https://github.com/betterleaks/betterleaks
Copyright (c) 2026 Zachary Rice

MIT License

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### Betterleaks

```text
MIT License

Copyright (c) 2026 Zachary Rice

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### OSV-SCALIBR

Licensed under the Apache License 2.0. The upstream repository has no NOTICE
file. Its LICENSE file carries these additional notices for files it includes
under other licences, reproduced from `google/osv-scalibr` (`main`, read
2026-12-15):

```text
------------------
File: extractor/filesystem/internal/walkdir_iterate.go
File: enricher/govulncheck/source/internal/result.go
File: enricher/govulncheck/source/internal/url/*
------------------

Copyright 2009, Google Inc.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

    * Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above
      copyright notice, this list of conditions and the following
      disclaimer in the documentation and/or other materials provided
      with the distribution.
    * Neither the name of the Google Inc. nor the names of its
      contributors may be used to endorse or promote products derived
      from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

------------------
File: enricher/reachability/rust/ar/reader.go
------------------

Copyright (c) 2013 Blake Smith <blakesmith0@gmail.com>

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```
