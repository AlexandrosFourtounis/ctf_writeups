# CipherZip - CTF Writeup

**Challenge Name:** CipherZip  
**Category:** Misc  
**Difficulty:** Easy  
**Points:** 595  

---

## TL;DR

A password-protected zip file containing the flag. The challenge description hints at using the **rockyou.txt** wordlist with "rock it". Cracked using `fcrackzip` to reveal password `joojoobhero`.

---

## Description

> This is simple zipfile cracking. Can you rock it?

---

## Initial Analysis / Recon

We're provided with a password-protected zip archive: `misc-cipherzip-challenge.zip`

First, let's examine what we're dealing with:

```bash
$ file misc-cipherzip-challenge.zip
misc-cipherzip-challenge.zip: Zip archive data, at least v1.0 to extract, compression method=store

$ unzip -l misc-cipherzip-challenge.zip
Archive:  misc-cipherzip-challenge.zip
  Length      Date    Time    Name
---------  ---------- -----   ----
       27  11-30-2025 23:03   flag.txt
---------                     -------
       27                     1 file
```

The archive contains a single file `flag.txt` (27 bytes). Attempting to extract it prompts for a password, confirming it's encrypted.

**Key Observation:** The challenge description says "Can you rock it?" - this is a clear hint toward using the **rockyou.txt** password wordlist, one of the most famous password lists in penetration testing.

---

## The Solution (Step-by-Step)

### Step 1: Install fcrackzip

We need a tool to perform dictionary attacks on zip files. `fcrackzip` is perfect for this:

```bash
$ brew install fcrackzip
```

### Step 2: Obtain the rockyou.txt Wordlist

The rockyou wordlist contains over 14 million real-world passwords leaked from the RockYou data breach. It's commonly used in CTF challenges and penetration testing.

Download it to the working directory or use an existing copy.

### Step 3: Crack the Password

Use `fcrackzip` with the dictionary attack mode (`-D`), validating each attempt with unzip (`-u`):

```bash
$ fcrackzip -u -D -p rockyou.txt misc-cipherzip-challenge.zip
```

**Flags explained:**
- `-u`: Use the unzip method to verify password (slower but more reliable)
- `-D`: Dictionary mode
- `-p rockyou.txt`: Path to the password wordlist

After processing through the wordlist, fcrackzip finds the password:

```
PASSWORD FOUND!!!!: pw == joojoobhero
```

### Step 4: Extract the Flag

Now that we have the password, extract the archive:

```bash
$ unzip -P joojoobhero misc-cipherzip-challenge.zip
Archive:  misc-cipherzip-challenge.zip
 extracting: flag.txt

$ cat flag.txt
FLAG{j00j00_r0ck5_y0u}
```

---

## The Flag

```
FLAG{j00j00_r0ck5_y0u}
```

---

## Key Takeaways

- **Always read challenge descriptions carefully** - "rock it" was a direct hint at rockyou.txt
- **Dictionary attacks** are effective when passwords are weak or reused
- **fcrackzip** is the go-to tool for cracking password-protected zip files
- The rockyou.txt wordlist remains one of the most valuable resources for password cracking in CTFs
