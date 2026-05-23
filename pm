#!/usr/bin/env python3
"""Secure CLI Password Manager with encrypted SQLite storage."""

import argparse
import csv
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import sqlite3
import string
import sys
import textwrap
from base64 import b64decode, b64encode
from datetime import datetime, timezone
from getpass import getpass
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

try:
    import pyperclip
    HAS_CLIPBOARD = True
except Exception:
    HAS_CLIPBOARD = False


# ─── Config ──────────────────────────────────────────────────────────────────
DB_DIR = Path.home() / ".pm"
DB_PATH = DB_DIR / "vault.db"
CONFIG_PATH = DB_DIR / "config.json"
LOCK_TIMEOUT = 300  # seconds (5 min) — reserved for future session-lock feature

# ─── Utils ───────────────────────────────────────────────────────────────────

CLEAR = "\033[2J\033[H"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
MAGENTA = "\033[95m"
CYAN = "\033[96m"
RESET = "\033[0m"


def _secure_mkdir(path: Path):
    """Create directory and immediately lock it down to owner-only."""
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o700)


def _secure_write(path: Path, text: str):
    """Write a file with owner-read-only permissions (0600)."""
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, text.encode())
    finally:
        os.close(fd)


def color(c, text):
    return f"{c}{text}{RESET}"



def print_banner():
    print(color(CYAN, "╔══════════════════════════════════════╗"))
    print(color(CYAN, "║      🔐  Vault Password Manager     ║"))
    print(color(CYAN, "╚══════════════════════════════════════╝"))
    print()


def _derive_key(master_password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600_000,
    )
    return b64encode(kdf.derive(master_password.encode()))


def _make_fernet(master_password: str, salt: bytes) -> Fernet:
    return Fernet(_derive_key(master_password, salt))


# ─── DB Init ─────────────────────────────────────────────────────────────────

def _get_db():
    return sqlite3.connect(str(DB_PATH))


def _init_db():
    _secure_mkdir(DB_DIR)
    db = _get_db()
    db.execute("""
        CREATE TABLE IF NOT EXISTS entries (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            title       TEXT NOT NULL,
            username    TEXT DEFAULT '',
            password    TEXT NOT NULL,
            url         TEXT DEFAULT '',
            notes       TEXT DEFAULT '',
            category    TEXT DEFAULT '',
            created_at  TEXT NOT NULL,
            updated_at  TEXT NOT NULL
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS meta (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
    """)
    # Migrate: add category column if missing
    cols = {r[1] for r in db.execute("PRAGMA table_info(entries)")}
    if "category" not in cols:
        db.execute("ALTER TABLE entries ADD COLUMN category TEXT DEFAULT ''")
    db.commit()
    db.close()
    # Ensure DB file itself is owner-only
    DB_PATH.chmod(0o600)


def _is_initialized() -> bool:
    return CONFIG_PATH.exists()


# ─── Master Password ─────────────────────────────────────────────────────────

def _setup_master_password():
    print(color(BLUE, "◆ First-time setup — create your master password"))
    print(color(DIM, "  This password unlocks your vault. It cannot be recovered."))
    print()
    while True:
        pw1 = getpass(color(YELLOW, "  Master password: "))
        pw2 = getpass(color(YELLOW, "  Confirm: "))
        if pw1 != pw2:
            print(color(RED, "  ✗ Passwords don't match. Try again.\n"))
            continue
        if len(pw1) < 8:
            print(color(RED, "  ✗ Must be at least 8 characters.\n"))
            continue
        break

    salt = os.urandom(32)
    pw_hash = hashlib.pbkdf2_hmac("sha256", pw1.encode(), salt, 600_000).hex()
    config = {"salt": b64encode(salt).decode(), "hash": pw_hash, "created": datetime.now(timezone.utc).isoformat()}
    _secure_mkdir(DB_DIR)
    _secure_write(CONFIG_PATH, json.dumps(config, indent=2))
    _init_db()

    # Store verification token
    fernet = _make_fernet(pw1, salt)
    token = fernet.encrypt(b"__VAULT_OK__")
    db = _get_db()
    db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", ("verify_token", token.decode()))
    db.commit()
    db.close()

    print(color(GREEN, "  ✓ Vault created successfully!\n"))


def _verify_master_password(pw: str) -> Fernet | None:
    config = json.loads(CONFIG_PATH.read_text())
    salt = b64decode(config["salt"])
    pw_hash = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 600_000).hex()
    if not hmac.compare_digest(pw_hash, config["hash"]):
        return None

    fernet = _make_fernet(pw, salt)
    # Verify token
    db = _get_db()
    row = db.execute("SELECT value FROM meta WHERE key='verify_token'").fetchone()
    db.close()
    if row:
        try:
            fernet.decrypt(row[0].encode())
        except InvalidToken:
            return None
    return fernet


def _unlock(fernet: Fernet | None = None, quiet: bool = False) -> Fernet | None:
    if fernet is not None:
        return fernet

    if not _is_initialized():
        print(color(RED, "✗ Vault not initialized. Run 'pm init' first."))
        return None

    attempts = 3
    while attempts > 0:
        pw = getpass(color(YELLOW, "  Master password: "))
        f = _verify_master_password(pw)
        if f:
            if not quiet:
                print(color(GREEN, "  ✓ Unlocked\n"))
            return f
        attempts -= 1
        if attempts > 0:
            msg = color(RED, f"  ✗ Wrong password ({attempts} attempt{'s' if attempts != 1 else ''} left)") + "\n"
            if quiet:
                print(msg, file=sys.stderr, end="")
            else:
                print(msg, end="")
    msg = color(RED, "  ✗ Too many failed attempts. Exiting.")
    if quiet:
        print(msg, file=sys.stderr)
    else:
        print(msg)
    return None


# ─── Password Generation ────────────────────────────────────────────────────

def generate_password(length=24, no_symbols=False, no_digits=False, no_upper=False):
    chars = string.ascii_lowercase
    if not no_upper:
        chars += string.ascii_uppercase
    if not no_digits:
        chars += string.digits
    if not no_symbols:
        chars += "!@#$%^&*()-_=+[]{}|;:,.<>?"

    if len(chars) < 4:
        print(color(RED, "✗ Character set too small."))
        return None

    # Calculate minimum length based on how many guaranteed chars we need
    guaranteed = (0 if no_upper else 1) + (0 if no_digits else 1) + (0 if no_symbols else 1) + 1
    if length < guaranteed:
        print(color(RED, f"✗ Length must be at least {guaranteed} for the selected character set."))
        return None

    # Ensure at least one from each enabled category
    pw = []
    if not no_upper:
        pw.append(secrets.choice(string.ascii_uppercase))
    if not no_digits:
        pw.append(secrets.choice(string.digits))
    if not no_symbols:
        pw.append(secrets.choice("!@#$%^&*()-_=+[]{}|;:,.<>?"))
    pw.append(secrets.choice(string.ascii_lowercase))

    remaining = length - len(pw)
    pw.extend(secrets.choice(chars) for _ in range(remaining))
    secrets.SystemRandom().shuffle(pw)
    return "".join(pw)


def _password_strength(password: str) -> tuple[str, int]:
    score = 0
    if len(password) >= 8:
        score += 1
    if len(password) >= 12:
        score += 1
    if len(password) >= 16:
        score += 1
    if re.search(r"[a-z]", password):
        score += 1
    if re.search(r"[A-Z]", password):
        score += 1
    if re.search(r"\d", password):
        score += 1
    if re.search(r"[!@#$%^&*()\-_=+\[\]{}|;:,.<>?]", password):
        score += 1

    if score <= 2:
        return color(RED, "Very Weak"), score
    elif score <= 4:
        return color(YELLOW, "Weak"), score
    elif score <= 6:
        return color(BLUE, "Good"), score
    else:
        return color(GREEN, "Strong"), score


# ─── Entry Operations ───────────────────────────────────────────────────────

def _now():
    return datetime.now(timezone.utc).isoformat()


def _encrypt(fernet: Fernet, plaintext: str) -> str:
    return fernet.encrypt(plaintext.encode()).decode()


def _decrypt(fernet: Fernet, ciphertext: str) -> str:
    return fernet.decrypt(ciphertext.encode()).decode()


def _fmt_time(iso_str):
    try:
        dt = datetime.fromisoformat(iso_str)
        return dt.strftime("%Y-%m-%d %H:%M")
    except Exception:
        return iso_str


# ─── CLI Commands ────────────────────────────────────────────────────────────

def cmd_add(fernet, args):
    print(color(BLUE, "── Add New Entry ──\n"))
    title = input(f"  {color(CYAN, 'Title')}: ").strip()
    if not title:
        print(color(RED, "✗ Title is required."))
        return

    uname = input(f"  {color(CYAN, 'Username')}: ").strip()
    url = input(f"  {color(CYAN, 'URL')}: ").strip()
    category = input(f"  {color(CYAN, 'Category')}: ").strip()

    pw_input = getpass(f"  {color(CYAN, 'Password')} (empty to generate): ")
    if not pw_input:
        pw_input = generate_password()
        if not pw_input:
            return
        # Copy generated password to clipboard
        _copy_to_clipboard(pw_input)
        print(color(GREEN, f"  ✓ Generated: {color(BOLD, pw_input)}"))
    strength_label, _ = _password_strength(pw_input)
    print(f"  Strength: {strength_label}")

    notes = input(f"  {color(CYAN, 'Notes')}: ").strip()

    db = _get_db()
    db.execute(
        "INSERT INTO entries (title, username, password, url, notes, category, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
        (title, uname, _encrypt(fernet, pw_input), url, notes, category, _now(), _now()),
    )
    db.commit()
    db.close()
    print(color(GREEN, f"\n  ✓ Added '{title}'"))


def cmd_list(fernet, args):
    db = _get_db()
    rows = db.execute("SELECT id, title, username, url, category, created_at FROM entries ORDER BY title").fetchall()
    db.close()

    if not rows:
        print(color(YELLOW, "  No entries yet. Use 'add' to create one."))
        return

    print(color(BLUE, f"── Entries ({len(rows)}) ──\n"))
    header = f"{color(DIM,'ID')}{RESET}  {color(DIM,'Title'):22}{RESET} {color(DIM,'Username'):20}{RESET} {color(DIM,'Category'):14}{RESET} {color(DIM,'Created')}"
    print(header)
    print(color(DIM, "─" * 80))
    for row in rows:
        eid, title, uname, url, cat, created = row
        cat_display = cat if cat else "─"
        print(f" {color(CYAN,str(eid)):>3}  {title[:22]:22} {uname[:20]:20} {cat_display[:14]:14} {_fmt_time(created)}")
    print()


def cmd_get(fernet, args):
    entry_id = args.id
    show = args.show
    pipe_mode = args.pipe

    db = _get_db()
    row = db.execute(
        "SELECT id, title, username, password, url, notes, category, created_at, updated_at FROM entries WHERE id=?",
        (entry_id,),
    ).fetchone()
    db.close()

    if not row:
        msg = color(RED, f"✗ Entry #{entry_id} not found.")
        if pipe_mode:
            print(msg, file=sys.stderr)
        else:
            print(msg)
        return

    eid, title, uname, enc_pw, url, notes, cat, created, updated = row
    try:
        password = _decrypt(fernet, enc_pw)
    except InvalidToken:
        msg = color(RED, "✗ Decryption failed. Session expired?")
        if pipe_mode:
            print(msg, file=sys.stderr)
        else:
            print(msg)
        return

    if pipe_mode:
        print(password, end="")
        return

    strength_label, _ = _password_strength(password)

    print(color(BLUE, f"── Entry #{eid}: {title} ──\n"))
    print(f"  {color(CYAN,'Title'):12} {title}")
    print(f"  {color(CYAN,'Username'):12} {uname}")
    print(f"  {color(CYAN,'URL'):12} {url or '─'}")
    print(f"  {color(CYAN,'Category'):12} {cat or '─'}")
    print(f"  {color(CYAN,'Strength'):12} {strength_label}")
    print(f"  {color(CYAN,'Created'):12} {_fmt_time(created)}")
    print(f"  {color(CYAN,'Updated'):12} {_fmt_time(updated)}")
    print(f"  {color(CYAN,'Notes'):12} {notes or '─'}")

    if show:
        print(f"\n  {color(CYAN,'Password')}: {color(BOLD,password)}")
    else:
        print(f"\n  {color(CYAN,'Password')}: {color(DIM,'*' * len(password))}")

    _copy_to_clipboard(password)
    print(color(GREEN, "  ✓ Copied to clipboard"))


def cmd_update(fernet, args):
    entry_id = args.id
    db = _get_db()
    row = db.execute("SELECT id, title, username, password, url, notes, category FROM entries WHERE id=?", (entry_id,)).fetchone()
    if not row:
        print(color(RED, f"✗ Entry #{entry_id} not found."))
        db.close()
        return

    eid, old_title, old_uname, enc_pw, old_url, old_notes, old_cat = row
    try:
        old_password = _decrypt(fernet, enc_pw)
    except InvalidToken:
        print(color(RED, "✗ Decryption failed."))
        db.close()
        return

    print(color(BLUE, f"── Update Entry #{entry_id} (leave blank to keep) ──\n"))

    title = input(f"  {color(CYAN,'Title')} [{old_title}]: ").strip() or old_title
    uname = input(f"  {color(CYAN,'Username')} [{old_uname}]: ").strip() or old_uname
    url = input(f"  {color(CYAN,'URL')} [{old_url}]: ").strip() or old_url
    category = input(f"  {color(CYAN,'Category')} [{old_cat}]: ").strip() or old_cat
    pw_input = getpass(f"  {color(CYAN,'Password')} (blank to keep): ")
    if pw_input:
        strength_label, _ = _password_strength(pw_input)
        print(f"  Strength: {strength_label}")
    else:
        pw_input = old_password
    notes = input(f"  {color(CYAN,'Notes')} [{old_notes}]: ").strip() or old_notes

    db.execute(
        "UPDATE entries SET title=?, username=?, password=?, url=?, notes=?, category=?, updated_at=? WHERE id=?",
        (title, uname, _encrypt(fernet, pw_input), url, notes, category, _now(), entry_id),
    )
    db.commit()
    db.close()
    print(color(GREEN, f"\n  ✓ Updated #{entry_id}"))


def cmd_delete(fernet, args):
    entry_id = args.id
    db = _get_db()
    row = db.execute("SELECT id, title FROM entries WHERE id=?", (entry_id,)).fetchone()
    if not row:
        print(color(RED, f"✗ Entry #{entry_id} not found."))
        db.close()
        return

    title = row[1]
    confirm = input(f"  Delete '{title}' (y/N)? ").strip().lower()
    if confirm != "y":
        print("  Cancelled.")
        db.close()
        return

    db.execute("DELETE FROM entries WHERE id=?", (entry_id,))
    db.commit()
    db.close()
    print(color(GREEN, f"  ✓ Deleted '{title}'"))


def cmd_search(fernet, args):
    query = args.query
    db = _get_db()
    rows = db.execute(
        "SELECT id, title, username, url, category, created_at FROM entries WHERE title LIKE ? OR username LIKE ? OR url LIKE ? OR category LIKE ? OR notes LIKE ? ORDER BY title",
        (f"%{query}%", f"%{query}%", f"%{query}%", f"%{query}%", f"%{query}%"),
    ).fetchall()
    db.close()

    if not rows:
        print(color(YELLOW, f"  No results for '{query}'"))
        return

    print(color(BLUE, f"── Search results for '{query}' ({len(rows)}) ──\n"))
    for row in rows:
        eid, title, uname, url, cat, created = row
        cat_display = cat if cat else "─"
        print(f"  {color(CYAN,str(eid)):>3}  {title[:30]:30}  {uname[:20]:20}  {cat_display[:14]:14}")
    print()


def cmd_gen(fernet, args):
    length = args.length or 24
    no_symbols = args.no_symbols
    no_digits = args.no_digits
    no_upper = args.no_upper

    pw = generate_password(length, no_symbols, no_digits, no_upper)
    if not pw:
        return

    strength_label, _ = _password_strength(pw)
    print(f"\n  {color(CYAN,'Generated')}: {color(BOLD,pw)}")
    print(f"  {color(CYAN,'Strength')}: {strength_label}")
    print(f"  {color(CYAN,'Length')}: {len(pw)}")

    _copy_to_clipboard(pw)
    print(color(GREEN, "  ✓ Copied to clipboard\n"))


def cmd_export(fernet, args):
    path = Path(args.output or (DB_DIR / "export.csv"))
    db = _get_db()
    rows = db.execute("SELECT title, username, password, url, notes, category FROM entries ORDER BY title").fetchall()
    db.close()

    if not rows:
        print(color(YELLOW, "  No entries to export."))
        return

    print(color(YELLOW, "  ⚠ WARNING: Export contains plaintext passwords. Keep this file secure and delete it when done."))
    confirm = input("  Continue? (y/N): ").strip().lower()
    if confirm != "y":
        print("  Cancelled.")
        return

    # Write with owner-only permissions (0600)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["title", "username", "password", "url", "notes", "category"])
        for row in rows:
            title, uname, enc_pw, url, notes, cat = row
            try:
                dec_pw = _decrypt(fernet, enc_pw)
            except InvalidToken:
                dec_pw = "DECRYPT_FAILED"
            writer.writerow([title, uname, dec_pw, url, notes, cat])
        os.write(fd, buf.getvalue().encode())
    finally:
        os.close(fd)

    print(color(GREEN, f"  ✓ Exported {len(rows)} entries to {path}"))
    print(color(YELLOW, f"  ⚠ Remember to delete {path} when no longer needed."))


def cmd_import_csv(fernet, args):
    path = Path(args.file)
    if not path.exists():
        print(color(RED, f"✗ File not found: {path}"))
        return

    imported = 0
    skipped = 0
    db = _get_db()
    with open(path, newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            title = row.get("title", "").strip()
            if not title:
                skipped += 1
                continue
            uname = row.get("username", "").strip()
            pw = row.get("password", "").strip()
            if not pw:
                pw = generate_password()
            url = row.get("url", "").strip()
            notes = row.get("notes", "").strip()
            category = row.get("category", "").strip()
            now = _now()
            db.execute(
                "INSERT INTO entries (title, username, password, url, notes, category, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
                (title, uname, _encrypt(fernet, pw), url, notes, category, now, now),
            )
            imported += 1
    db.commit()
    db.close()
    print(color(GREEN, f"  ✓ Imported {imported} entries from {path}{' (' + str(skipped) + ' skipped)' if skipped else ''}"))


def cmd_strength(fernet, args):
    pw = getpass(color(YELLOW, "  Password to check: "))
    label, score = _password_strength(pw)
    print(f"\n  {color(CYAN,'Strength')}: {label}")
    bar = "█" * score + "░" * (7 - score)
    print(f"  {color(DIM,'[')}{color(GREEN if score >= 6 else YELLOW if score >= 4 else RED, bar)}{color(DIM,']')}")
    print(f"  {color(CYAN,'Length')}: {len(pw)}")
    criteria = [
        ("≥ 8 chars", len(pw) >= 8),
        ("≥ 12 chars", len(pw) >= 12),
        ("≥ 16 chars", len(pw) >= 16),
        ("Lowercase", bool(re.search(r"[a-z]", pw))),
        ("Uppercase", bool(re.search(r"[A-Z]", pw))),
        ("Digits", bool(re.search(r"\d", pw))),
        ("Symbols", bool(re.search(r"[!@#$%^&*()\-_=+\[\]{}|;:,.<>?]", pw))),
    ]
    print()
    for label, ok in criteria:
        icon = color(GREEN, "✓") if ok else color(RED, "✗")
        print(f"    {icon} {label}")
    print()


def cmd_stats(fernet, args):
    db = _get_db()
    total = db.execute("SELECT COUNT(*) FROM entries").fetchone()[0]
    categories = db.execute("SELECT category, COUNT(*) FROM entries GROUP BY category ORDER BY COUNT(*) DESC").fetchall()
    db.close()

    print(color(BLUE, f"── Vault Statistics ──\n"))
    print(f"  {color(CYAN,'Total entries')}: {total}")
    print(f"  {color(CYAN,'Categories')}:")
    for cat, cnt in categories:
        cat_display = cat if cat else color(DIM, "(uncategorized)")
        bar = "█" * cnt
        print(f"    {cat_display}: {cnt} {color(DIM,bar)}")
    print()


def _wipe_vault():
    """Delete vault contents without removing DB_DIR itself.

    shutil.rmtree(DB_DIR) fails inside Docker because DB_DIR is the
    bind-mount root — the kernel returns EBUSY when the mount point
    directory itself is removed.  Deleting only the contents works in
    both native and container environments.
    """
    for item in DB_DIR.iterdir():
        if item.is_dir():
            shutil.rmtree(str(item))
        else:
            item.unlink()


def cmd_init(fernet, args):
    force = getattr(args, "force", False)
    if _is_initialized():
        if force:
            _wipe_vault()
            print(color(DIM, "  Old vault removed."))
        else:
            print(color(YELLOW, "  Vault already initialized."))
            confirm = input("  Re-initialize? This will delete all data! (y/N): ").strip().lower()
            if confirm != "y":
                return
            _wipe_vault()
            print(color(DIM, "  Old vault removed."))
    _setup_master_password()


def _copy_to_clipboard(text):
    if not HAS_CLIPBOARD:
        return
    try:
        pyperclip.copy(text)
    except Exception:
        pass


# ─── SSH ─────────────────────────────────────────────────────────────────────

def cmd_ssh(fernet, args):
    entry_id = args.id
    port = args.port

    db = _get_db()
    row = db.execute(
        "SELECT id, title, username, password, url, notes, category FROM entries WHERE id=?",
        (entry_id,),
    ).fetchone()
    db.close()

    if not row:
        print(color(RED, f"✗ Entry #{entry_id} not found."), file=sys.stderr)
        return

    eid, title, uname, enc_pw, url, notes, cat = row
    try:
        password = _decrypt(fernet, enc_pw)
    except InvalidToken:
        print(color(RED, "✗ Decryption failed."), file=sys.stderr)
        return

    if not uname:
        print(color(RED, "✗ Entry has no username."), file=sys.stderr)
        return

    if not url:
        print(color(RED, "✗ Entry has no URL/host."), file=sys.stderr)
        return

    host = url.split("://")[-1].split("/")[0].split(":")[0]

    # Resolve the absolute path NOW, before any PATH manipulation could occur
    sshpass_path = shutil.which("sshpass")
    if not sshpass_path:
        print(color(RED, "✗ sshpass not found. Install: sudo pacman -S sshpass"), file=sys.stderr)
        return

    # Use SSHPASS env var + "-e" flag so the password never appears in the process argument list
    env = os.environ.copy()
    env["SSHPASS"] = password

    ssh_cmd = [sshpass_path, "-e", "ssh", "-o", "StrictHostKeyChecking=accept-new"]
    if port:
        ssh_cmd.extend(["-p", str(port)])
    ssh_cmd.append(f"{uname}@{host}")

    print(color(GREEN, f"  Connecting to {uname}@{host}...\n"), file=sys.stderr)
    # Use the resolved absolute path in execve to prevent PATH hijacking
    os.execve(sshpass_path, ssh_cmd, env)


# ─── Main ────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        prog="pm",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=textwrap.dedent("""\
            🔐 Vault - Encrypted CLI Password Manager

            Examples:
              pm init                    First-time setup
              pm add                     Add a new entry
              pm ls                      List all entries
              pm get 1                   Show entry #1 (copy password)
              pm get 1 --show            Show password in plaintext
              pm update 1                Update entry #1
              pm rm 1                    Delete entry #1
              pm find github             Search for 'github'
              pm gen --length 32         Generate a password
              pm strength               Check a password's strength
              pm export                 Export all to CSV
              pm import file.csv        Import from CSV
              pm stats                  Vault statistics
              pm ssh 1                  SSH into a server using entry #1
        """),
    )

    sub = parser.add_subparsers(dest="command", metavar="")

    # init
    p_init = sub.add_parser("init", help="Initialize the vault (first-time setup)")
    p_init.add_argument("--force", "-f", action="store_true", help="Force re-initialize without confirmation")

    # add
    sub.add_parser("add", help="Add a new entry")

    # list
    p_ls = sub.add_parser("ls", aliases=["list"], help="List all entries")

    # get
    p_get = sub.add_parser("get", help="Show an entry and copy password")
    p_get.add_argument("id", type=int, help="Entry ID")
    p_get.add_argument("--show", "-s", action="store_true", help="Show password in plaintext")
    p_get.add_argument("--pipe", "-p", action="store_true", help="Output only the password (for piping into other commands)")

    # update
    p_upd = sub.add_parser("update", aliases=["edit"], help="Update an entry")
    p_upd.add_argument("id", type=int, help="Entry ID")

    # delete
    p_del = sub.add_parser("delete", aliases=["rm", "del"], help="Delete an entry")
    p_del.add_argument("id", type=int, help="Entry ID")

    # search
    p_find = sub.add_parser("search", aliases=["find", "f"], help="Search entries")
    p_find.add_argument("query", help="Search query")

    # generate
    p_gen = sub.add_parser("gen", aliases=["generate"], help="Generate a random password")
    p_gen.add_argument("--length", "-l", type=int, default=24, help="Password length (default: 24)")
    p_gen.add_argument("--no-symbols", action="store_true", help="Exclude symbols")
    p_gen.add_argument("--no-digits", action="store_true", help="Exclude digits")
    p_gen.add_argument("--no-upper", action="store_true", help="Exclude uppercase letters")

    # export
    p_export = sub.add_parser("export", help="Export entries to CSV")
    p_export.add_argument("--output", "-o", help="Output path (default: ~/.pm/export.csv)")

    # import
    p_import = sub.add_parser("import", help="Import entries from CSV")
    p_import.add_argument("file", help="CSV file to import")

    # strength
    p_strength = sub.add_parser("strength", aliases=["check"], help="Check password strength")
    # Note: password is always prompted via getpass — never accepted as a CLI argument
    # to prevent it appearing in shell history or process listings.

    # stats
    sub.add_parser("stats", help="Vault statistics")

    # ssh
    p_ssh = sub.add_parser("ssh", help="SSH into a server using stored credentials")
    p_ssh.add_argument("id", type=int, help="Entry ID")
    p_ssh.add_argument("--port", "-P", type=int, help="SSH port (default: 22)")

    # lock
    sub.add_parser("lock", help="Lock the vault (end session)")

    args = parser.parse_args()

    # ── No args / help ──
    if not args.command:
        print_banner()
        parser.print_help()
        print()
        if _is_initialized():
            print(color(GREEN, "  ✓ Vault initialized"))
        else:
            print(color(YELLOW, "  ○ Vault not initialized — run 'pm init'"))
        return

    # ── Init (doesn't need unlock) ──
    if args.command in ("init",):
        cmd_init(None, args)
        return

    # ── Generate (doesn't need unlock) ──
    if args.command in ("gen", "generate"):
        cmd_gen(None, args)
        return

    # ── Strength (doesn't need unlock) ──
    if args.command in ("strength", "check"):
        cmd_strength(None, args)
        return

    # ── Commands requiring unlock ──
    if not _is_initialized():
        print(color(RED, "✗ Vault not initialized. Run 'pm init' first."))
        return

    quiet = getattr(args, 'pipe', False) or getattr(args, 'quiet', False)
    fernet = _unlock(quiet=quiet)
    if not fernet:
        sys.exit(1)

    cmds = {
        "add": cmd_add,
        "ls": cmd_list,
        "list": cmd_list,
        "get": cmd_get,
        "update": cmd_update,
        "edit": cmd_update,
        "delete": cmd_delete,
        "rm": cmd_delete,
        "del": cmd_delete,
        "search": cmd_search,
        "find": cmd_search,
        "f": cmd_search,
        "export": cmd_export,
        "import": cmd_import_csv,
        "stats": cmd_stats,
        "ssh": cmd_ssh,
    }

    cmd = cmds.get(args.command)
    if cmd:
        cmd(fernet, args)
    elif args.command == "lock":
        print(color(GREEN, "  Locked."))
    else:
        print(color(RED, f"  Unknown command: {args.command}"))


if __name__ == "__main__":
    main()
