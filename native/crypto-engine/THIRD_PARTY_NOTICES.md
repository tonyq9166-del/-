# Third-party notices

## CMS issuer Name compatibility (local patch, 2026-10-24)

The pinned gmsm v0.43.0 PKCS#7 signer lookup has a local patch in
`vendor/github.com/emmansun/gmsm/pkcs7/name_match.go` and `verify.go`.
IssuerAndSerialNumber matches the issuer Name semantics plus the exact serial,
and rejects multiple matching certificates. Original certificate, signedAttrs,
content and signature bytes are not rewritten. Unknown attribute matching rules
retain their original ASN.1 type and value. This is not certificate trust or a
complete Unicode 3.2 stringprep conformance claim; matching uses the same
documented attribute and mapping policy as the frontend with current Unicode
normalization/case folding.

`golang.org/x/text` **v0.34.0** supplies Unicode NFKC normalization and full case
folding for that matcher. Source: https://go.googlesource.com/text/+/refs/tags/v0.34.0/ .
Module checksum: `h1:oL/Qq0Kdaqxa1KbNeMKwQq0reLCCaFtqu2eNuSeNHbk=`;
the official module requires Go 1.24.0 and is compatible with this Go 1.26 build.
Only its required packages are vendored. Copyright belongs to The Go Authors;
the complete BSD-3-Clause license and patent grant are retained in
`vendor/golang.org/x/text/LICENSE` and `vendor/golang.org/x/text/PATENTS`.

The native crypto engine uses `github.com/emmansun/gmsm` v0.43.0 for its
standards-based SM9 and ZUC implementations.

MIT License

Copyright (c) 2020 Sun Yimin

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

## Go standard library: ML-KEM

ML-KEM-768 and ML-KEM-1024 use Go's `crypto/mlkem`, implementing final
NIST FIPS 203 (2024-08-13): https://doi.org/10.6028/NIST.FIPS.203.
Usage guidance: NIST SP 800-227 (2025-09-18),
https://doi.org/10.6028/NIST.SP.800-227.
Known-answer tests use `crypto/mlkem/mlkemtest` and public NIST ACVP vectors;
their pinned source and case identifiers are recorded in `mlkem_test.go`.
These tests do not constitute NIST/CMVP certification of this application.

When calculation learning is explicitly requested, the same ML-KEM operation
uses a controlled source copy of Go **go1.26.8**'s ML-KEM reference implementation
(`src/crypto/internal/fips140/mlkem/mlkem768.go`, `mlkem1024.go`, `field.go`),
under the following Go BSD 3-Clause license. The copies retain the original
2023/2024 Go Authors copyright headers and add request-local, bounded,
read-only observation of actual sampling, polynomial and NTT computations.
Private Go-runtime dependencies are replaced by their public standard-library
equivalents; this separately compiled copy is **not** represented as the Go
FIPS validated module. The source hashes and adaptations are recorded in
`internal/observedmlkem/UPSTREAM.json`. Normal operations without a learning
observer continue to use the unmodified public `crypto/mlkem` API.

The vendored gmsm source also includes controlled per-instance observation
extensions and the FIPS 204/205 empty-message correction; it is derived from,
and is not byte-for-byte identical to, upstream v0.43.0. The original MIT
copyright and permission notice above applies to those source files.
The controlled extensions also observe the actual SM2 signer, verifier,
encryption/decryption and key-exchange executions, and the actual PKCS#7
content digests and DER signature attributes. SMX509 preserves its existing
algorithm/public-key checks while forwarding only a request-local observer
through the same SM2 verification call. No global callback, second signing,
second encryption or alternative certificate-trust implementation is added.

The controlled PKCS#7 BER reader accepts bounded leading-zero length octets
in unsigned CMS envelopes, as permitted by ITU-T X.690 (02/2021) 8.1.3.5
Note 2. Lengths are checked before reads, bounded to four octets and signed
31-bit values; malformed EOC, parent-boundary escapes and excessive recursion
fail explicitly. Newly accepted leading-zero lengths inside signedAttrs are
rejected rather than normalized into different signature input. Previously
accepted DER and BER attribute compatibility is preserved; the original CMS,
signature octets, PDF ByteRange and file bytes are never modified.

Go BSD-style license:

Copyright 2009 The Go Authors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

* Redistributions of source code must retain the above copyright notice,
  this list of conditions and the following disclaimer.
* Redistributions in binary form must reproduce the above copyright
  notice, this list of conditions and the following disclaimer in the
  documentation and/or other materials provided with the distribution.
* Neither the name of Google LLC nor the names of its contributors may be
  used to endorse or promote products derived from this software without
  specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.
