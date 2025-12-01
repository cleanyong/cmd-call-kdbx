use std::{fs::File, io::Read, path::PathBuf};

use anyhow::{bail, Context, Result};
use clap::Parser;
use keepass::{
    config::DatabaseConfig,
    db::{Entry, Group, NodeRef},
    Database, DatabaseKey,
};
use rpassword::prompt_password;
use sha2::{Digest, Sha256};

/// Simple CLI to search entries in a KeePass KDBX database.
#[derive(Parser, Debug)]
#[command(
    name = "cmd-call-kdbx",
    about = "Search entries in a KeePass KDBX (.kdbx) database"
)]
struct Args {
    /// Path to the .kdbx database
    #[arg(short, long, required_unless_present = "gen_keyfile")]
    database: Option<PathBuf>,

    /// Search keyword (case-insensitive, matches title/username/url/notes)
    #[arg(short = 'q', long, required_unless_present_any = ["create", "gen_keyfile"])]
    keyword: Option<String>,

    /// Master password (if omitted, will be prompted interactively)
    #[arg(short = 'P', long)]
    password: Option<String>,

    /// Optional key file for the database
    #[arg(short = 'f', long)]
    keyfile: Option<PathBuf>,

    /// Create a new empty KDBX database instead of searching
    #[arg(long)]
    create: bool,

    /// Optional database name (only used when creating)
    #[arg(long)]
    db_name: Option<String>,

    /// Generate a random KeePass keyfile and write it to this path
    #[arg(long)]
    gen_keyfile: Option<PathBuf>,
}

fn main() -> Result<()> {
    let args = Args::parse();

    if let Some(path) = &args.gen_keyfile {
        return generate_keyfile(path);
    }

    if args.create {
        let db_path = args
            .database
            .as_ref()
            .expect("database path is required when creating");
        return create_database(&args, db_path);
    }

    let db_path = args
        .database
        .as_ref()
        .expect("database path is required when searching");

    let key = build_db_key(args.password.clone(), &args.keyfile, "Master password: ")?;

    // Open database
    let mut db_file = File::open(db_path)
        .with_context(|| format!("Failed to open database {:?}", db_path))?;
    let db =
        Database::open(&mut db_file, key).context("Failed to open / decrypt KDBX database")?;

    let keyword = args
        .keyword
        .as_ref()
        .expect("keyword is required unless --create is set")
        .to_lowercase();

    println!("Searching for keyword: \"{}\"\n", keyword);

    // Traverse all nodes under root
    for node in &db.root.children {
        match node.as_ref() {
            NodeRef::Group(g) => search_group(g, &keyword),
            NodeRef::Entry(e) => search_entry(e, &keyword),
        }
    }

    Ok(())
}

fn build_db_key(
    password_arg: Option<String>,
    keyfile: &Option<PathBuf>,
    prompt: &str,
) -> Result<DatabaseKey> {
    let password = match password_arg {
        Some(p) => p,
        None => prompt_password(prompt)?,
    };

    let mut key = DatabaseKey::new().with_password(&password);
    if let Some(keyfile_path) = keyfile {
        let mut keyfile = File::open(keyfile_path)
            .with_context(|| format!("Failed to open keyfile {:?}", keyfile_path))?;
        key = key
            .with_keyfile(&mut keyfile)
            .context("Failed to read keyfile")?;
    }

    Ok(key)
}

fn create_database(args: &Args, db_path: &PathBuf) -> Result<()> {
    if db_path.exists() {
        bail!(
            "Refusing to overwrite existing file {:?}. Remove it first if you really want to recreate.",
            db_path
        );
    }

    let key = build_db_key(
        args.password.clone(),
        &args.keyfile,
        "Master password for new database: ",
    )?;

    let mut db = Database::new(DatabaseConfig::default());
    if let Some(name) = &args.db_name {
        db.meta.database_name = Some(name.clone());
    }

    db.save(
        &mut File::create(db_path)
            .with_context(|| format!("Failed to create database file {:?}", db_path))?,
        key,
    )
    .context("Failed to save new KDBX database")?;

    println!(
        "Created new KDBX database at {:?} (KDBX4, AES-256, Argon2-based KDF).",
        db_path
    );

    Ok(())
}

fn generate_keyfile(path: &PathBuf) -> Result<()> {
    if path.exists() {
        bail!(
            "Refusing to overwrite existing keyfile {:?}. Remove it first if you really want to recreate.",
            path
        );
    }

    // Generate 32 random bytes using /dev/urandom (KeePass will accept this as key material)
    let mut bytes = [0u8; 32];
    let mut rng = File::open("/dev/urandom")
        .context("Failed to open /dev/urandom to generate random keyfile bytes")?;
    rng.read_exact(&mut bytes)
        .context("Failed to read random bytes from /dev/urandom")?;

    // Build hex groups like KeePass XML v2.0 keyfile format: 8 groups of 4 bytes (8 hex chars)
    let mut groups: Vec<String> = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut g = String::new();
        for b in chunk {
            g.push_str(&format!("{:02X}", b));
        }
        groups.push(g);
    }

    let mut data_body = String::new();
    data_body.push_str("            ");
    for (i, g) in groups.iter().enumerate() {
        if i > 0 {
            if i % 4 == 0 {
                data_body.push('\n');
                data_body.push_str("            ");
            } else {
                data_body.push(' ');
            }
        }
        data_body.push_str(g);
    }

    // Hash attribute: KeePass uses the first 4 bytes of the SHA-256 of the key bytes.
    let hash_bytes = Sha256::digest(&bytes);
    let hash = hash_bytes[..4]
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<String>();

    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<KeyFile>
    <Meta>
        <Version>2.0</Version>
    </Meta>
    <Key>
        <Data Hash="{hash}">
{data_body}
        </Data>
    </Key>
</KeyFile>
"#
    );

    std::fs::write(path, xml.as_bytes())
        .with_context(|| format!("Failed to write keyfile XML to {:?}", path))?;

    println!(
        "Generated new KeePass XML keyfile v2.0 at {:?}.",
        path
    );

    Ok(())
}

fn search_group(group: &Group, kw: &str) {
    for node in &group.children {
        match node.as_ref() {
            NodeRef::Group(g) => search_group(g, kw),
            NodeRef::Entry(e) => search_entry(e, kw),
        }
    }
}

fn search_entry(entry: &Entry, kw: &str) {
    let title = entry.get_title().unwrap_or("").to_string();
    let username = entry.get_username().unwrap_or("").to_string();
    let password = entry.get_password().unwrap_or("").to_string();
    let url = entry.get_url().unwrap_or("").to_string();
    let notes = entry.get("Notes").unwrap_or("").to_string();
    let matched = title.to_lowercase().contains(kw)
        || username.to_lowercase().contains(kw)
        || url.to_lowercase().contains(kw)
        || notes.to_lowercase().contains(kw)
        || password.to_lowercase().contains(kw);

    if matched {
        println!("----------------------------------------");
        println!("Title   : {}", title);
        println!("Username: {}", username);
        println!("Password: {}", password);
        println!("URL     : {}", url);
        if !notes.is_empty() {
            println!("Notes   : {}", shorten_notes(&notes, 200));
        }
    }
}

fn shorten_notes(notes: &str, max_len: usize) -> String {
    if notes.len() <= max_len {
        notes.to_string()
    } else {
        format!("{}...", &notes[..max_len])
    }
}
