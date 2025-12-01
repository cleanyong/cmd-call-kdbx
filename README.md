cmd-call-kdbx
=============

`cmd-call-kdbx` is a small Rust CLI tool for working with KeePass KDBX databases:

- Search entries in an existing KDBX file (including printing passwords).
- Create a new empty KDBX4 database.
- Generate a KeePass‑compatible XML keyfile (`.keyx`).

It is built on top of the [`keepass`](https://crates.io/crates/keepass) crate.

## Build

```bash
cd cmd-call-kdbx
cargo build
```

All examples below assume you run commands from the `cmd-call-kdbx` directory.

## 1. Generate a KeePass XML keyfile

Generate a new random keyfile in KeePass v2 XML format:

```bash
cargo run -- --gen-keyfile my-keyfile.keyx
```

Notes:

- If `my-keyfile.keyx` already exists, the command will refuse to overwrite it.
- The tool generates 32 random bytes and writes them as:
  - `<Data>`: hex‑encoded, grouped 8 × 4 bytes, 4 groups per line.
  - `Hash` attribute: first 4 bytes (8 hex chars) of `SHA‑256(key_bytes)`.
- The resulting file can be used both by KeePass GUI and this CLI as a keyfile.

## 2. Create a new KDBX database

Create a new empty KDBX4 database (Root group only):

```bash
cargo run -- \
  -d /path/to/new-db.kdbx \
  --create \
  -P 'veryg00d' \
  -f my-keyfile.keyx \
  --db-name "My Passwords"
```

Flags:

- `-d, --database <PATH>` (required when creating): output `.kdbx` path.
- `--create`: switch into “create database” mode instead of search.
- `-P, --password <PWD>`: master password. If omitted, you will be prompted:
  - `Master password for new database: `
- `-f, --keyfile <PATH>`: optional KeePass keyfile (e.g. `my-keyfile.keyx`).
- `--db-name <NAME>`: optional database name (what KeePass shows in the UI).

Safety:

- If the target database file already exists, it will **not** be overwritten.

After creating, you can open the new DB in KeePass GUI with:

- Password: the value you used with `-P` (or entered at prompt).
- Keyfile: `my-keyfile.keyx` (if you specified `-f`).

## 3. Search entries in an existing KDBX

Search for a keyword across Title / UserName / URL / Notes / Password:

```bash
cargo run -- \
  -d /path/to/existing-db.kdbx \
  -q github \
  -P 'veryg00d' \
  -f my-keyfile.keyx
```

Flags:

- `-d, --database <PATH>` (required unless `--gen-keyfile`): KDBX database path.
- `-q, --keyword <KW>` (required unless `--create` or `--gen-keyfile`):
  case‑insensitive search term.
- `-P, --password <PWD>`: master password. If omitted, you will be prompted:
  - `Master password: `
- `-f, --keyfile <PATH>`: optional KeePass keyfile.

Example output:

```text
Searching for keyword: "github"

----------------------------------------
Title   : GitHub
Username: alice@example.com
Password: s3cr3t-P@ssw0rd
URL     : https://github.com/login
Notes   : personal account
```

## 4. Modes summary

- `--gen-keyfile <PATH>`  
  Generate a KeePass XML keyfile. Does not touch any database.

- `--create -d <DB> [-P <PWD>] [-f <KEYFILE>] [--db-name <NAME>]`  
  Create a new empty KDBX4 database.

- `-d <DB> -q <KW> [-P <PWD>] [-f <KEYFILE>]`  
  Search existing database entries and print matching ones (including passwords).

Only **one** of `--create` / `--gen-keyfile` / search mode is active per run.

## 5. Security note

- The tool prints passwords in plaintext to standard output. Use it only on trusted machines and terminals.
- The keyfile and database are as secure as the environment where you generate and store them; protect those files and your master password appropriately.

