# Signet — BSC Proxy De-Aliasing & Clean Pair Security API

**Honeypot protection checks if you can sell today. Signet checks if the deployer can forge your approval tomorrow.**

Signet is a real-time **BNB Smart Chain (BSC)** token security API and Clean Pair Stream. It ingests PancakeSwap `PairCreated` events at 15-block finality, de-aliases **EIP-1167 / EIP-1967 / EIP-1822** proxies to their underlying implementation contracts, and runs **Slither IR + Semgrep** static analysis to catch cryptographic signature forgery (`SIG-01`) and cross-chain replay (`SIG-03`) vulnerabilities.

---

## Live API & Endpoints

* **Base URL:** `https://signet-api-i2v7.onrender.com`
* **Interactive Docs (Swagger):** [`/docs`](https://signet-api-i2v7.onrender.com/docs)
* **Pricing & Plans:** [`/pricing`](https://signet-api-i2v7.onrender.com/pricing)
* **Methodology & Case Study:** [`/methodology`](https://signet-api-i2v7.onrender.com/methodology) · [`/case-study`](https://signet-api-i2v7.onrender.com/case-study)

| Surface | Endpoint | Target Buyer |
| :--- | :--- | :--- |
| **Clean Pair Stream (REST)** | `GET /v1/feed/new-pairs` | Trading Bots, Snipers, Screeners |
| **Clean Pair Stream (WS)** | `WS /v1/feed/ws?api_key=<key>` | Real-time Bot Execution (<15ms push) |
| **Launchpad Trust Badge** | `GET /v1/badge/{address}.svg` | BSC Launchpads & Token Factories |
| **Presale Cache Warm** | `POST /v1/launchpad/presale` | Pre-DEX Launchpad Listings |
| **Full Token Scan** | `GET /v1/scan/{address}` | Deep SIG-01 / SIG-03 Audit Verdict |

### Quickstart (`curl`)

```bash
# Clean Pair Stream (requires X-API-Key)
curl -H "X-API-Key: <your-api-key>" \
  "https://signet-api-i2v7.onrender.com/v1/feed/new-pairs?canonical_only=true&limit=10"

# Embeddable Launchpad Transparency Badge (180x28 SVG)
<a href="https://signet-api-i2v7.onrender.com/methodology">
  <img src="https://signet-api-i2v7.onrender.com/v1/badge/{token_address}.svg" width="180" height="28" />
</a>
```

---

## Commercial Plans & 7-Day Sandbox

| Plan | Price | Target | What's Included |
| :--- | :---: | :--- | :--- |
| **7-Day Sandbox Trial** | **\$0** | Evaluation | `sandbox_test_7d` key for REST & WebSocket pair stream + SVG badges |
| **Clean Pair Stream Feed** | **\$499/mo** | Trading Bots & Snipers | 15-block finality feed, pre-resolved proxy targets, canonical quote filtering (`WBNB`/`USDT`/`USDC`) |
| **Pro Bot Security Bundle** | **\$899/mo** | Bots & Analytics Desks | Clean Pair Stream + priority `SIG-01`/`SIG-03` verdicts + webhook alerts |
| **Launchpad Transparency Badges** | **\$1,499/mo** | BSC Launchpads | White-label `180×28` SVG badges, presale cache-warming hook, custom domain & SLA |

---

## Detection Engine & Proxy Resolution

Signet combines on-chain proxy resolution with a two-engine hierarchical static analysis pipeline:

* **SIG-01 (Unchecked `ecrecover` Zero-Address Return)** — *Slither IR / SSA data-flow*: Verifies that the address returned by `ecrecover` is strictly validated against `address(0)` before authorization or state mutation, preventing signature forgery via malformed signatures ($v/r/s = 0$).
* **SIG-03 (Missing Chain-ID / Domain Separator Binding)** — *Semgrep syntactic pre-filter*: Flags digest calculations (`keccak256(abi.encodePacked(...))`) that omit `block.chainid`, `address(this)`, or an EIP-712 domain separator.
* **On-Chain Proxy De-Aliasing** — Resolves **EIP-1967** (implementation & beacon slots), **EIP-1822** (UUPS), and **EIP-1167** (minimal clone bytecode) transparently via BSC RPC before fetching verified source code from **Etherscan V2** (`chainid=56`) with **Sourcify** fallback and dynamic `solc-select` switching.

---

## Architecture & Persistence

* **API Server:** FastAPI + Uvicorn (`api/main.py`) deployed on Render (`render.yaml`).
* **Database & Cache:** Turso libSQL (`api/db.py`, `api/cache.py`, `api/auth.py`) for persistent pair feeds, dynamic API keys, and audit verdicts, with automatic local SQLite fallback.
* **Ingestion:** Scheduled PancakeSwap `PairCreated` worker (`ingest_pair_created.py` via `.github/workflows/ingest.yml`).

---

## Local Development & CLI Audit Workflow

```bash
git clone https://github.com/Omni-Hektic/signet.git
cd signet

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Run the API locally (falls back to local audit_cache.db when TURSO_* env vars are unset)
uvicorn api.main:app --reload --port 8000
```

For standalone local contract audits (requires `slither-analyzer`, `semgrep`, and `solc-select`):

```bash
export ETHERSCAN_KEY="your_etherscan_v2_api_key"

# Audit a specific token address
python3 fetch_and_audit.py --address 0x3efbfff95576e1d23cf6ead0acd2e73f4d6a7777 --apikey $ETHERSCAN_KEY --out findings.json

# Generate structured Markdown audit report
python3 generate_report.py --input findings.json --out report.md
```

---

## Known Limitations

Detailed architectural trade-offs and detector edge cases are documented in [`ARCHITECTURE.md`](ARCHITECTURE.md) and [`METHODOLOGY.md`](METHODOLOGY.md):

| Gap | Impact |
| :--- | :--- |
| **SIG-03 Slither data-flow** | Misses non-standard function names and assembly-built digests |
| **SIG-11 uninitialized signer** | Does not detect constructor-set signers left at `address(0)` |
| **Assembly `ecrecover`** | `staticcall(gas(), 0x01, ...)` produces no finding |
| **Struct-field / pre-checked signer** | Known false-positive patterns on `sigData.signer = ecrecover(...)` and pre-checked signers |
| **Non-standard permit names** | Semgrep regex misses custom names like `_transferWithSignature` or `spendWithSig` |
