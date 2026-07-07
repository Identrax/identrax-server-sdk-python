# Identrax Server SDK — Python

Stdlib-only Python client for the [Identrax](https://github.com/Identrax) v2 **org API**.

**Package:** `identrax` · **Repository:** [`identrax-server-sdk-python`](https://github.com/Identrax/identrax-server-sdk-python)

## Install

```bash
pip install identrax
pip install "identrax[fast]"   # optional native Ed25519
```

Requires Python 3.9+.

## Quick start

```python
from identrax import Identrax, verify_webhook_signature

client = Identrax("https://api.identrax.com", "key_...", "sec_...")
result = client.create_verification("12345678901", ["identity.basic"], "account_opening")

ok = verify_webhook_signature("whsec_...", header, body, now_unix)
```

## Tests

```bash
pip install -e ".[fast]"
python -m unittest discover -s tests -v
```

## Sibling SDKs

See [identrax-server-sdk-typescript](https://github.com/Identrax/identrax-server-sdk-typescript) for the full cross-language matrix.

## License

Proprietary — © Identrax.
