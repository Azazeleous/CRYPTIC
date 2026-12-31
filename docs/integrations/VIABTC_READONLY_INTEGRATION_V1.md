# ViaBTC Read-Only Integration v1

**Status:** additive implementation committed to CRYPTIC main; runtime activation pending credential configuration and ViaBTC IP allowlisting.  
**Scope:** read-only ViaBTC Pool API monitoring and payout-destination comparison.  
**Non-goals:** Stratum job acquisition/submission, consensus mining, withdrawal mutation, Coinbase account access, or transaction signing.

## Implementation

- adapters/viabtc_readonly.py uses Python standard library only.
- Reads account metadata, BTC hashrate, worker pages, profit summary/history, and payment history.
- Uses the documented X-API-KEY header. The selected read endpoints are documented as not requiring request signatures; the Secret Key is therefore not loaded or used by this read-only adapter.
- Does not persist credentials. API key is read from VIABTC_API_KEY at process start.
- Optional expected BTC destination is read from CRYPTIC_EXPECTED_BTC_PAYOUT_ADDRESS.
- Account ingestion intentionally omits observer access keys, email, and phone fields.
- Payout destination comparison is observational only. It never changes ViaBTC payout settings.
- Payment records are labelled as pool-side records only. Blockchain confirmation and Coinbase account credit remain separate, unverified states.

## Runtime configuration

Set these values in the trusted host's secret/configuration environment; do not commit them to Git or paste them into chat:

- VIABTC_API_KEY — API key identifier from ViaBTC.
- VIABTC_API_BASE — optional; defaults to https://www.viabtc.net.
- VIABTC_TIMEOUT — optional; defaults to 15 seconds.
- CRYPTIC_EXPECTED_BTC_PAYOUT_ADDRESS — optional Coinbase BTC deposit address to compare with ViaBTC's currently configured withdrawal destination.

The API Secret Key is not needed for the unsigned read endpoints used here. Keep it in the operator's secure secret store for any separately reviewed endpoint that explicitly requires signing.

## Run

From the CRYPTIC repository root:

    python -m adapters.viabtc_readonly --coin BTC

To compare the ViaBTC withdrawal address with the operator-configured expected BTC destination:

    python -m adapters.viabtc_readonly --coin BTC --expected-payout-address YOUR_BTC_DEPOSIT_ADDRESS

Optional date bounds:

    python -m adapters.viabtc_readonly --coin BTC --start-date 2026-12-01 --end-date 2026-12-31

The command emits a JSON snapshot. It does not print the API key or secret.

## ViaBTC whitelist activation

ViaBTC requires the caller's actual public outbound IP to be added to API Management before API requests are accepted. Do not whitelist an assumed address. On the machine that will run the adapter, determine its egress address using an approved network diagnostic, then add that exact address in ViaBTC API Management. ViaBTC's UI may require email/GA verification to confirm the whitelist change.

## Coinbase and payout verification boundary

The adapter compares the destination returned by ViaBTC account information with CRYPTIC_EXPECTED_BTC_PAYOUT_ADDRESS. A match means only that the configured pool withdrawal address equals the operator-supplied expected address.

A ViaBTC payment-history row (amount, destination, transaction ID, timestamp) is not proof of blockchain confirmation or Coinbase account credit. This integration does not have a Coinbase deposit-address or deposit-history API binding. Those two checks must remain NOT_CHECKED / NOT_CONNECTED until a supported source is connected and independently queried. Do not mark a pool payment as a Coinbase deposit merely because a transaction ID exists.

## Mining boundary

The existing src/mining/sha256d.py is a finite-window Bitcoin SHA-256d scanner. This adapter does not turn it into a Stratum miner. A production pool miner still needs a separate, independently tested Stratum V1 client, job/template parsing, extranonce and merkle-branch construction, share-target validation, reconnect/submit logic, and live accepted/rejected share receipts. No such functionality is claimed by this API adapter.

## Tests

Run:

    python -m unittest tests.test_viabtc_readonly

The tests use a fake transport and validate response parsing, pagination, secret-field omission, API failure handling, and non-mutating payout comparison. Live API authentication, IP whitelist access, and Coinbase receipt credit are not covered by unit tests.
