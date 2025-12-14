# FARGO - CTF Challenge Writeup

## Challenge Information

- **Challenge Name:** FARGO
- **Category:** Reverse Engineering
- **Difficulty:** Medium
- **Flag:** `FLAG{y4ah_sur3_y0u_betch4a}`

---

## TL;DR

A PyInstaller-packed Python 3.12 executable that stores Firebase service account credentials in plain text within the compiled bytecode. Extracting the `.pyc` file and using `strings` reveals the credentials, which can be used with Firebase Admin SDK to query the Firestore database and retrieve the flag.

---

## Description

> A PyInstaller executable named `fargo` is provided. The goal is to reverse engineer the binary and extract the hidden flag.

---

## Initial Analysis / Recon

### File Inspection

The challenge provides a single executable file named `fargo`. Initial checks reveal it's a PyInstaller-packed Python application:

```bash
$ file fargo
fargo: Mach-O 64-bit executable arm64

$ strings fargo | grep -i python
Python 3.12
libpython3.12.dylib
```

The executable was created with PyInstaller and uses **Python 3.12**, which is important for later steps.

### Extracting the PyInstaller Archive

Using [pyinstxtractor](https://github.com/extremecoders-re/pyinstxtractor), we can extract the contents:

```bash
$ python3 pyinstxtractor.py fargo
[+] Processing fargo
[+] Pyinstaller version: 2.1+
[+] Python version: 3.12
[+] Length of package: 8728334 bytes
[+] Found 75 files in CArchive
[+] Beginning extraction...please standby
[+] Possible entry point: pyiboot01_bootstrap.pyc
[+] Possible entry point: pyi_rth_inspect.pyc
[+] Possible entry point: fargo_loader.pyc
[+] Found 313 files in PYZ archive
[+] Successfully extracted pyinstaller archive: fargo

$ cd fargo_extracted/
$ ls -lh fargo_loader.pyc
-rw-r--r--  1 user  staff   2.1K Dec 13 00:00 fargo_loader.pyc
```

The entry point appears to be **`fargo_loader.pyc`**, which likely contains the main logic.

---

## Rabbit Holes

### Attempting Standard Decompilation

The first instinct is to decompile the `.pyc` file using tools like `uncompyle6` or `decompyle3`:

```bash
$ uncompyle6 fargo_loader.pyc
Traceback (most recent call last):
  ...
  File "...marshal.py", line 222, in r_object
    raise ValueError("bad marshal data (unknown type code)")
ValueError: bad marshal data (unknown type code)
```

**Why this failed:** Python 3.12 introduced changes to the bytecode format and marshal data structures. Most decompilers haven't caught up yet, making them unreliable for Python 3.12+ bytecode.

### Manual Bytecode Analysis

Attempting to manually parse the bytecode structure:

```python
import dis
import marshal

with open('fargo_loader.pyc', 'rb') as f:
    # Skip magic number and metadata
    f.seek(16)  # Standard Python 3.6+ header
    code = marshal.load(f)
```

This approach revealed that the bytecode header is 16 bytes (magic number + timestamp/hash + size field), but manually disassembling still proved difficult due to Python 3.12's opcodes.

---

## The Solution (Step-by-Step)

### Step 1: Extract Strings from the Bytecode

Since decompilation isn't working, we can use a simpler approach: extract all readable strings from the `.pyc` file. Python bytecode stores string literals in plain text within the code object.

```bash
$ strings fargo_loader.pyc
```

This reveals a large JSON structure embedded in the bytecode:

```json
{
  "type": "service_account",
  "project_id": "ctfchallenger",
  "private_key_id": "3c4241...a14",
  "private_key": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANB...7pA==\n-----END PRIVATE KEY-----\n",
  "client_email": "firebase-adminsdk-...@ctfchallenger.iam.gserviceaccount.com",
  "client_id": "114285061655863891526",
  "auth_uri": "https://accounts.google.com/o/oauth2/auth",
  "token_uri": "https://oauth2.googleapis.com/token",
  "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
  "client_x509_cert_url": "https://www.googleapis.com/robot/v1/metadata/x509/firebase-adminsdk-...iam.gserviceaccount.com"
}
```

**Key Insight:** The application stores Firebase service account credentials directly in the source code. These credentials provide full access to the Firebase project.

### Step 2: Save the Credentials

Extract the JSON credentials and save them to a file:

```bash
$ strings fargo_loader.pyc | grep -A 20 '"type": "service_account"' > service_account.json
```

Clean up the JSON to ensure it's properly formatted (remove any extra newlines or artifacts from the `strings` output).

### Step 3: Connect to Firebase Firestore

Create a Python script to authenticate with Firebase and query the database:

```python
import firebase_admin
from firebase_admin import credentials, firestore
import json

# Load the extracted service account credentials
with open('service_account.json', 'r') as f:
    creds_dict = json.load(f)

# Initialize Firebase Admin SDK
cred = credentials.Certificate(creds_dict)
firebase_admin.initialize_app(cred)

# Get Firestore client
db = firestore.client()

# List all collections
print("[*] Listing collections...")
collections = db.collections()
for collection in collections:
    print(f"[+] Found collection: {collection.id}")

# Query the 'secret' collection (common name for CTF flags)
print("\n[*] Querying 'secret' collection...")
docs = db.collection('secret').stream()

for doc in docs:
    print(f"[+] Document ID: {doc.id}")
    data = doc.to_dict()
    print(f"[+] Data: {data}")
    
    # Look for flag field
    if 'flag' in data:
        print(f"\n[!] FLAG FOUND: {data['flag']}")
```

### Step 4: Install Dependencies and Run

Install the Firebase Admin SDK:

```bash
$ pip install firebase-admin
```

Run the script:

```bash
$ python firebase_solution.py
[*] Listing collections...
[+] Found collection: secret

[*] Querying 'secret' collection...
[+] Document ID: flag_document
[+] Data: {'flag': 'FLAG{y4ah_sur3_y0u_betch4a}'}

[!] FLAG FOUND: FLAG{y4ah_sur3_y0u_betch4a}
```

---

## Key Takeaways

1. **PyInstaller is not encryption:** PyInstaller bundles Python code into an executable, but the bytecode and string literals remain largely intact and extractable.

2. **Secrets in source code:** Hardcoded credentials (API keys, service accounts, passwords) can be extracted from compiled binaries. Never embed secrets directly in application code.

3. **Python 3.12+ decompilation:** Newer Python versions may not be supported by traditional decompilers. String extraction with `strings` is a reliable fallback.

4. **Firebase security:** Service account credentials provide full administrative access to Firebase projects. They should be stored securely (environment variables, secret managers) and never committed to source control.

---

## The Flag

```
FLAG{y4ah_sur3_y0u_betch4a}
```

---

## Tools Used

- [pyinstxtractor](https://github.com/extremecoders-re/pyinstxtractor) - PyInstaller archive extractor
- `strings` - Unix utility for extracting printable strings
- `firebase-admin` - Python SDK for Firebase Admin operations
- Python 3.10+ - For running the solution script

