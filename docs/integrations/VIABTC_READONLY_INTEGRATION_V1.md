# ViaBTC Read-Only Integration v1

**Status:** additive implementation committed to CRYPTIC main; runtime activation pending credential configuration and ViaBTC IP allowlisting.  
**Scope:** read-only ViaBTC Pool API monitoring and payout-destination comparison.  
**Non-goals:** Stratum job acquisition/submission, consensus mining, withdrawal mutation, Coinbase account access, or transaction signing.

## Implementation

- adapters/viabtc_readonly.py uses Python standard library only.
- adapters/viabtc_keyring.py is an optional launcher that retrieves the API key from the operating system credential store and passes it only to the child process environment.
- Reads account metadata, BTC hashrate, worker pages, profit summary/history, and payment history.
- Uses the documented X-API-KEY header. The selected read endpoints are documented as not requiring request signatures; the Secret Key is therefore not loaded or used by this read-only adapter.
- The API key is not committed, printed, or passed on the command line.
- Optional expected BTC destination is read from CRYPTIC_EXPECTED_BTC_PAYOUT_ADDRESS.
- Account ingestion intentionally omits observer access keys, email, and phone fields.
- Payout destination comparison is observational only. It never changes ViaBTC payout settings.
- Payment records are labelled as pool-side records only. Blockchain confirmation and Coinbase account credit remain separate, unverified states.

## Runtime configuration

Preferred Windows setup uses the OS credential manager through the optional Python keyring package:

    python -m pip install keyring
    python -m keyring set CRYPTIC-ViaBTC api_key

The keyring command prompts for the value. Do not put the key in a command argument, source file, screenshot, or chat. On Windows, verify that the active keyring backend is the Windows credential manager before storing credentials.

The ViaBTC Secret Key is not required for the unsigned read endpoints used here. If retaining it in the same OS credential manager for a future, separately reviewed signed endpoint:

    python -m keyring set CRYPTIC-ViaBTC secret_key

The current adapter does not retrieve or use secret_key.

Alternative process-environment configuration is supported for managed secret-injection environments:

- VIABTC_API_KEY — API key identifier from ViaBTC.
- VIABTC_API_BASE — optional; defaults to https://www.viabtc.net.
- VIABTC_TIMEOUT — optional; defaults to 15 seconds.
- CRYPTIC_EXPECTED_BTC_PAYOUT_ADDRESS — optional Coinbase BTC deposit address to compare with ViaBTC's currently configured withdrawal destination.

Do not commit any of these values to Git.

## Run

From the CRYPTIC repository root, preferred keyring-backed launch:

    python -m adapters.viabtc_keyring --coin BTC

Alternative when the host injects VIABTC_API_KEY securely into the process environment:

    python -m adapters.viabtc_readonly --coin BTC

To compare the ViaBTC withdrawal address with the operator-configured expected BTC destination:

    python -m adapters.viabtc_keyring --coin BTC --expected-payout-address YOUR_BTC_DEPOSIT_ADDRESS

Optional date bounds:

    python -m adapters.viabtc_keyring --coin BTC --start-date 2026-12-01 --end-date 2026-12-31

The command emits a JSON snapshot. It does not print the API key or secret.

## ViaBTC whitelist activation

ViaBTC requires the caller's actual public outbound IP to be added to API Management before API requests are accepted. Do not whitelist an assumed address. Determine egress from the exact host that will run the adapter, then add that exact address in ViaBTC API Management. ViaBTC's UI may require email/GA verification to confirm the whitelist change.

## Coinbase and payout verification boundary

The adapter compares the destination returned by ViaBTC account information with CRYPTIC_EXPECTED_BTC_PAYOUT_ADDRESS. A match means only that the configured pool withdrawal address equals the operator-supplied expected address.

A ViaBTC payment-history row (amount, destination, transaction ID, timestamp) is not proof of blockchain confirmation or Coinbase account credit. This integration does not have a Coinbase deposit-address or deposit-history API binding. Those two checks must remain NOT_CHECKED / NOT_CONNECTED until a supported source is connected and independently queried. Do not mark a pool payment as a Coinbase deposit merely because a transaction ID exists.

## Mining boundary

The existing src/mining/sha256d.py is a finite-window Bitcoin SHA-256d scanner. This adapter does not turn it into a Stratum miner. A production pool miner still needs a separate, independently tested Stratum V1 client, job/template parsing, extranonce and merkle-branch construction, share-target validation, reconnect/submit logic, and live accepted/rejected share receipts. No such functionality is claimed by this API adapter.

## Tests

Run:

    python -m unittest tests.test_viabtc_readonly

The tests use a fake transport and validate response parsing, pagination, secret-field omission, API failure handling, and non-mutating payout comparison. Live API authentication, IP whitelist access, and Coinbase receipt credit are not covered by unit tests.
