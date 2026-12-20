# SecureTestData

**Data Masking and Tokenization — FIŠ, Data Security and Protection**

An educational Python application for preparing protected test datasets and checking their consistency. The main demo uses **20 synthetic students and 100 grades**. No real student data is required.

## Main features

- Configurable masking policies, synthetic replacements and generalization.
- Random, numeric and HMAC-based tokenization with preserved table relationships.
- Encrypted ID maps using Fernet, AES-256-GCM or ChaCha20-Poly1305, with authorized ID lookup.
- Administrator/tester roles, dynamic masking and optional password protection of the master key.
- CSV/SQLite export, fresh validation and a format contract for the supported school schema.
- Encrypted dataset backups and validated rollback, with a safety snapshot and preserved run history.
- A laboratory for additional transformations and separate synthetic privacy, utility and performance experiments.

## Run locally

Python **3.12 is recommended**. From the project directory, run the following in Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe setup_demo.py
.\.venv\Scripts\python.exe verify_final.py
.\.venv\Scripts\python.exe app.py
```

On Linux/macOS, create the environment with `python3 -m venv .venv` and use `.venv/bin/python` for the remaining commands.

Open **http://127.0.0.1:5000**. Initial administrator and tester passwords are printed when their accounts are first created. Store them privately. Setup preserves existing accounts and data.

`verify_final.py` runs **150 selected regression tests** using temporary datasets. The symbolic-link test may be skipped on Windows when the required permissions are unavailable.

## Scope and limitations

This is a **local educational prototype**, not a production deployment or a guarantee of anonymity. Exported CSV/SQLite data remains readable; maps and backup files receive separate encryption. Dataset rollback does not restore accounts or keys and is not full disaster recovery. Retain the master key and, when enabled, its vault passphrase separately.

Runtime data, credentials, keys, private maps, backups and virtual environments are excluded from version control. A fresh setup generates its own synthetic data and secrets.
