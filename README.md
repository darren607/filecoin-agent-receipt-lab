# Filecoin Agent Receipt Lab

A storage agent receives no reply. Did the service reserve storage once or twice? This offline demonstration shows how a signed receipt resolves that uncertainty for an exact retry.

Open **Receipt_Lab.html** locally in a current Chrome browser. Start with the lost reply, inspect the first reservation, and compare the two receipt IDs. Both records show six units used. Try changing one signed byte to see the signature check fail. The viewer works offline without an account or installation.

## What the example tests

A scripted agent tries to reserve storage under a seven-day allowance of 10 simulated USDFC. A JavaScript service checks signed delegation and request records, records the simulated amount and returns a signed outcome. It accepts two unique operations, rejects nine attempts and returns the original receipt on one repeated request. The final counter is 10,000 thousandths of one simulated unit.

The browser checks the signature on the encoded outcome. The Python verifier independently checks the content digests of the delegation, requests and receipts, verifies the service's Ed25519 signatures, checks each outcome's invocation link and rejects 12 altered outcomes. Verification demonstrates consistency within this fixture. It assumes the supplied service key is trusted. The viewer and verifier do not establish any real provider identity, external storage or payment.

The code uses legacy UCAN 0.9.1 encoding through ucanto. The owner gives a separate EIP-712 approval tied to the delegation's content ID. Checks include changes to the domain and limit. The store is in memory and the revocation state is a test input. A durable journal, parallel execution checks, UCAN v1 alignment, passkey cases and Rust/Go adapters are proposed future work.

**Public deterministic test keys only. Never fund these keys or use them with a live account.** No real wallet, API credentials, RPC service, model or chain transaction is required.

## Reproduce the results

Tested with Node 24 and Python 3.12. Downloading development packages requires an internet connection. Run the following in a fresh copy. The scripts regenerate vectors.json and Receipt_Lab.html.

```sh
npm ci --ignore-scripts --no-audit --no-fund
node test.mjs
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python confirm.py
.venv/bin/python build_viewer.py
```

For the optional browser test, use a computer with Google Chrome installed. This test opens the local HTML file with network access disabled, verifies 12 intact and 12 altered samples, checks for horizontal overflow at phone width and saves viewer.png.

```sh
npm install --no-save --package-lock=false --ignore-scripts --no-audit --no-fund playwright
node browser-test.cjs
```

## Expected results

- The Node harness passes all 12 cases and records two unique approvals worth a total of 10 simulated USDFC.
- The Python checker verifies 12 outcomes and rejects all 12 altered copies.
- The browser test verifies 12 original samples and rejects each edited copy.
- The SHA-256 digest of the supplied vectors.json is `b464c9fab4d6e354ed4c2424d44933b357b03d0ca1cf8a9c203adb2c27de1c3e`.

## License

Copyright 2026 TCGSCARDSSHOP INC.

The original code, viewer and generated fixtures are licensed under the [Apache License, Version 2.0](LICENSE). Dependencies retain their respective licenses. The package is marked private in package.json to prevent accidental publication to the npm registry.
