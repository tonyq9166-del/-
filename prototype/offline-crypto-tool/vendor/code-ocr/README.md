# Local OCR assets

Unmodified browser Worker from Tesseract.js 6.0.1, embedded-WASM cores from tesseract.js-core 6.0.0, and English / simplified Chinese `4.0.0_best_int` language data from @tesseract.js-data packages 1.0.0.

- Reproduce: `node scripts/vendor_code_ocr.mjs`. Downloads only pinned public npm archives, verifies SHA-512 before extracting allowlisted files, and executes no package lifecycle scripts.
- `manifest.json` records package integrity, upstream archive member and SHA-256 for every imported file.
- Tesseract.js and its core are Apache-2.0: see `tesseract-LICENSE.md`, `core-LICENSE`, and bundled Worker dependency notices in `worker.min.js.LICENSE.txt`.
- Language data originates from [naptha/tessdata](https://github.com/naptha/tessdata), whose [model license](https://github.com/naptha/tessdata/blob/gh-pages/LICENSE) is Apache-2.0 (license text also in `core-LICENSE`). The npm wrapper metadata declares MIT and is retained in `eng-package.json` / `chi_sim-package.json`; wrapper JavaScript is not distributed or executed.
- All Worker, core and language paths are fixed to this directory by `workspace-code-ocr.js`; no runtime CDN fallback or image upload is requested. Language caching is disabled; code and images are not saved to IndexedDB.
- The adapter uses the pinned Worker's `load`, `loadLanguage`, `initialize`, `setParameters`, `recognize` message protocol. Keeping direct control of the Worker permits cancellation during initialization as well as recognition. Upgrades require rerunning actual image and cancellation tests.

These OCR language models are not a large language model. Recognition errors can change code semantics; users can compare the retained original image with editable text before running the existing static analyzer.
