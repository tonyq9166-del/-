# Bundled browser dependency

`argon2.umd.min.js` is the unmodified Argon2 browser distribution from `hash-wasm` 4.12.0, loaded only inside the PPK worker. It contains its WASM bytes; no network fetch is needed.

- Upstream: https://github.com/Daninet/hash-wasm
- SHA-256: `dcec617a2e1b700fa132d1583a186cb70611113395e869f2dd6cc82b415d3094`
- License: `hash-wasm-LICENSE` (MIT; upstream license includes implementation credits).

`forge.min.js` is the browser distribution from `node-forge` 1.4.0 with one local RSA-PSS zero-salt correction. The PSS decoder must use an empty salt when `sLen = 0`; JavaScript `substr(-0)` otherwise incorrectly selects the full buffer. No signature check is bypassed.

- Official package: https://registry.npmjs.org/node-forge/-/node-forge-1.4.0.tgz
- Package SHA-512 (SRI): `sha512-LarFH0+6VfriEhqMMcLX2F7SwSXeWwnEAJEsYm5QKWchiVYVvJyV9v7UDvUv+w5HO23ZpQTXDv/GxdDdMyOuoQ==`
- Upstream browser file SHA-256: `d9b9074e6861200d676e25dcfe97889db5e8f4150bb766d29c491ad709a51b58`
- License: `node-forge-LICENSE` (BSD-3-Clause OR GPL-2.0).


- Locally corrected browser SHA-256: `6f9fcfc82eb2b68383da338753a032ab2e223372a437219ce08b323e1c4a5d40`.

