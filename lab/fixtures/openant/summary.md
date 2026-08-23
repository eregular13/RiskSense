# OpenAnt summary — clearstream/payments-api

Fixture markdown for SenseReady ingest tests. No exploit steps are included.

## SQL injection in checkout total calculation

- severity: critical
- CWE-89
- file: apps/checkout/payment.py

User-controlled discount codes reach a SQL interpreter without parameterization.

## Hardcoded payment-gateway credential

- severity: high
- CWE-798
- file: apps/checkout/config.py
