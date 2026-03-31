#!/usr/bin/env python3
"""
Credentials Manager
===================
A CLI tool to store credentials in a locally encrypted vault file.

Usage:
  creds.py init      <vault>               Create a new vault
  creds.py sections  <vault>               List sections
  creds.py add-section  <vault> <name>     Add a section
  creds.py remove-section <vault> <name>   Remove a section (and its credentials)
  creds.py add       <vault> -s <section>  Add a credential
  creds.py list      <vault>               List all credentials
  creds.py show      <vault> <id>          Show full credential details
  creds.py edit      <vault> <id>          Edit a credential
  creds.py delete    <vault> <id>          Delete a credential
  creds.py search    <vault> <query>       Search credentials
  creds.py change-password <vault>         Re-encrypt with a new password
"""

import json
import os
import uuid

import click
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# ── Binary file layout ──────────────────────────────────────────────────────
# Offset  Size   Content
#  0       4     Magic: b"CRED"
#  4       1     Version (currently 1)
#  5      16     Salt  (random per write)
# 21      12     Nonce (random per write)
# 33       *     AES-256-GCM ciphertext + 16-byte tag
# ───────────────────────────────────────────────────────────────────────────

MAGIC       = b"CRED"
VERSION     = 1
SALT_SIZE   = 16
NONCE_SIZE  = 12
KDF_ITERS   = 600_000   # NIST SP 800-132 recommended minimum


# ── Cryptography helpers ────────────────────────────────────────────────────

def _derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=KDF_ITERS,
    )
    return kdf.derive(password.encode("utf-8"))


def _encrypt(plaintext: bytes, password: str) -> bytes:
    salt  = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key   = _derive_key(password, salt)
    cipher = AESGCM(key).encrypt(nonce, plaintext, None)
    return MAGIC + bytes([VERSION]) + salt + nonce + cipher


def _decrypt(raw: bytes, password: str) -> bytes:
    min_size = 4 + 1 + SALT_SIZE + NONCE_SIZE + 16  # tag is 16 bytes
    if len(raw) < min_size:
        raise click.ClickException("File is too small to be a valid vault.")
    if raw[:4] != MAGIC:
        raise click.ClickException("Not a credentials vault file.")
    version = raw[4]
    if version != VERSION:
        raise click.ClickException(f"Unsupported vault version: {version}")
    salt      = raw[5 : 5 + SALT_SIZE]
    nonce     = raw[5 + SALT_SIZE : 5 + SALT_SIZE + NONCE_SIZE]
    ciphertext = raw[5 + SALT_SIZE + NONCE_SIZE :]
    key = _derive_key(password, salt)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, None)
    except Exception:
        raise click.ClickException("Wrong password or corrupted vault.")


# ── Vault I/O — always reads/writes the file directly, no cached state ──────

def _read_vault(path: str, password: str) -> dict:
    """Decrypt the vault file and return its contents as a dict."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except FileNotFoundError:
        raise click.ClickException(f"Vault file not found: {path}")
    return json.loads(_decrypt(raw, password))


def _write_vault(path: str, vault: dict, password: str) -> None:
    """Encrypt and atomically write the vault to disk."""
    plaintext = json.dumps(vault, indent=2, ensure_ascii=False).encode("utf-8")
    encrypted = _encrypt(plaintext, password)
    tmp = path + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(encrypted)
    os.replace(tmp, path)   # atomic on POSIX


def _empty_vault() -> dict:
    return {"version": 1, "sections": {}}


# ── Display / lookup helpers ────────────────────────────────────────────────

def _sid(full_id: str) -> str:
    """Return the 8-character short ID used in display and lookups."""
    return full_id[:8]


def _find_credential(vault: dict, cred_id: str):
    """Return (section_key, credential_dict) or raise ClickException."""
    for sec_key, sec in vault["sections"].items():
        for cred in sec["credentials"]:
            if cred["id"].startswith(cred_id):
                return sec_key, cred
    raise click.ClickException(
        f"No credential found with id prefix '{cred_id}'."
    )


def _prompt_vault_password(confirm: bool = False) -> str:
    if confirm:
        return click.prompt(
            "Vault password",
            hide_input=True,
            confirmation_prompt="Confirm vault password",
        )
    return click.prompt("Vault password", hide_input=True)


def _rule(width: int = 60, char: str = "─") -> str:
    return char * width


# ── CLI ─────────────────────────────────────────────────────────────────────

@click.group()
@click.version_option("1.0.0", prog_name="creds")
def cli():
    """Credentials Manager — encrypted, file-based credential storage."""


# ── init ────────────────────────────────────────────────────────────────────

@cli.command()
@click.argument("vault_file")
def init(vault_file):
    """Create a new encrypted vault file."""
    if os.path.exists(vault_file):
        raise click.ClickException(f"File already exists: {vault_file}")
    password = _prompt_vault_password(confirm=True)
    _write_vault(vault_file, _empty_vault(), password)
    click.echo(f"Vault created: {vault_file}")


# ── sections ─────────────────────────────────────────────────────────────────

@cli.command()
@click.argument("vault_file")
def sections(vault_file):
    """List all sections."""
    password = _prompt_vault_password()
    vault    = _read_vault(vault_file, password)
    secs = vault["sections"]
    if not secs:
        click.echo("No sections yet. Use add-section to create one.")
        return
    click.echo(f"\n{_rule()}")
    click.echo(f"  {'Section':<24}  Credentials")
    click.echo(_rule())
    for sec in secs.values():
        count = len(sec["credentials"])
        click.echo(f"  {sec['name']:<24}  {count}")
    click.echo()


# ── add-section ──────────────────────────────────────────────────────────────

@cli.command("add-section")
@click.argument("vault_file")
@click.argument("section_name")
def add_section(vault_file, section_name):
    """Add a new section (e.g. 'Personal', 'Work', 'Alice')."""
    password = _prompt_vault_password()
    vault    = _read_vault(vault_file, password)
    key = section_name.lower()
    if key in vault["sections"]:
        raise click.ClickException(f"Section '{section_name}' already exists.")
    vault["sections"][key] = {"name": section_name, "credentials": []}
    _write_vault(vault_file, vault, password)
    click.echo(f"Section '{section_name}' added.")


# ── remove-section ───────────────────────────────────────────────────────────

@cli.command("remove-section")
@click.argument("vault_file")
@click.argument("section_name")
def remove_section(vault_file, section_name):
    """Remove a section and ALL its credentials (irreversible)."""
    password = _prompt_vault_password()
    vault    = _read_vault(vault_file, password)
    key = section_name.lower()
    if key not in vault["sections"]:
        raise click.ClickException(f"Section '{section_name}' not found.")
    count = len(vault["sections"][key]["credentials"])
    click.confirm(
        f"Remove section '{section_name}' with {count} credential(s)?",
        abort=True,
    )
    del vault["sections"][key]
    _write_vault(vault_file, vault, password)
    click.echo(f"Section '{section_name}' removed.")


# ── add ──────────────────────────────────────────────────────────────────────

@cli.command()
@click.argument("vault_file")
@click.option("--section", "-s", required=True, help="Section name to add to.")
def add(vault_file, section):
    """Add a new credential to a section."""
    password = _prompt_vault_password()
    vault    = _read_vault(vault_file, password)
    key = section.lower()
    if key not in vault["sections"]:
        raise click.ClickException(
            f"Section '{section}' not found. "
            "Create it first with:  add-section"
        )
    click.echo()
    name      = click.prompt("Name")
    username  = click.prompt("Username / email")
    cred_pass = click.prompt(
        "Password", hide_input=True, confirmation_prompt="Confirm password"
    )
    url   = click.prompt("URL      (optional, Enter to skip)", default="")
    notes = click.prompt("Notes    (optional, Enter to skip)", default="")

    cred = {
        "id":       str(uuid.uuid4()),
        "name":     name,
        "username": username,
        "password": cred_pass,
        "url":      url,
        "notes":    notes,
    }
    vault["sections"][key]["credentials"].append(cred)
    _write_vault(vault_file, vault, password)
    click.echo(
        f"\nCredential '{name}' added to '{section}'  "
        f"(id: {_sid(cred['id'])})"
    )


# ── list ─────────────────────────────────────────────────────────────────────

@cli.command("list")
@click.argument("vault_file")
@click.option("--section", "-s", default=None, help="Show only this section.")
@click.option(
    "--show-passwords", "-p", is_flag=True, help="Reveal stored passwords."
)
def list_credentials(vault_file, section, show_passwords):
    """List all credentials (optionally filtered by section)."""
    password = _prompt_vault_password()
    vault    = _read_vault(vault_file, password)
    secs = dict(vault["sections"])
    if section:
        key = section.lower()
        if key not in secs:
            raise click.ClickException(f"Section '{section}' not found.")
        secs = {key: secs[key]}

    if not secs:
        click.echo("No sections found.")
        return

    for sec in secs.values():
        creds = sec["credentials"]
        click.echo(f"\n{_rule()}")
        click.echo(f"  {sec['name'].upper()}  ({len(creds)} credential(s))")
        click.echo(_rule())
        if not creds:
            click.echo("  (empty)")
            continue

        # Dynamic column widths
        w_id   = max(8,  max(len(_sid(c["id"]))       for c in creds))
        w_name = max(12, max(len(c["name"])            for c in creds))
        w_user = max(20, max(len(c["username"])        for c in creds))
        w_url  = max(6,  max(len(c.get("url", ""))    for c in creds))

        hdr = (
            f"  {'ID':<{w_id}}  {'Name':<{w_name}}  "
            f"{'Username':<{w_user}}  {'URL':<{w_url}}"
        )
        if show_passwords:
            hdr += "  Password"
        click.echo(hdr)
        click.echo(
            f"  {'─'*w_id}  {'─'*w_name}  {'─'*w_user}  {'─'*w_url}"
            + ("  ────────" if show_passwords else "")
        )
        for c in creds:
            row = (
                f"  {_sid(c['id']):<{w_id}}  {c['name']:<{w_name}}  "
                f"{c['username']:<{w_user}}  {c.get('url',''):<{w_url}}"
            )
            if show_passwords:
                row += f"  {c['password']}"
            click.echo(row)
    click.echo()


# ── show ─────────────────────────────────────────────────────────────────────

@cli.command()
@click.argument("vault_file")
@click.argument("cred_id")
def show(vault_file, cred_id):
    """Show all details of a credential, including its password."""
    password = _prompt_vault_password()
    vault    = _read_vault(vault_file, password)
    sec_key, cred = _find_credential(vault, cred_id)
    sec_name = vault["sections"][sec_key]["name"]

    click.echo(f"\n{_rule(44)}")
    click.echo(f"  Section:   {sec_name}")
    click.echo(f"  ID:        {_sid(cred['id'])}")
    click.echo(f"  Name:      {cred['name']}")
    click.echo(f"  Username:  {cred['username']}")
    click.echo(f"  Password:  {cred['password']}")
    if cred.get("url"):
        click.echo(f"  URL:       {cred['url']}")
    if cred.get("notes"):
        click.echo(f"  Notes:     {cred['notes']}")
    click.echo(f"{_rule(44)}\n")


# ── edit ─────────────────────────────────────────────────────────────────────

@cli.command()
@click.argument("vault_file")
@click.argument("cred_id")
def edit(vault_file, cred_id):
    """Edit a credential (press Enter to keep the current value)."""
    password = _prompt_vault_password()
    vault    = _read_vault(vault_file, password)
    sec_key, cred = _find_credential(vault, cred_id)

    click.echo(
        f"\nEditing '{cred['name']}' — press Enter to keep the current value.\n"
    )
    cred["name"]     = click.prompt("Name",     default=cred["name"])
    cred["username"] = click.prompt("Username", default=cred["username"])
    new_pass = click.prompt(
        "Password (Enter to keep current)",
        default="",
        hide_input=True,
        show_default=False,
    )
    if new_pass:
        cred["password"] = new_pass
    cred["url"]   = click.prompt("URL",   default=cred.get("url",   ""))
    cred["notes"] = click.prompt("Notes", default=cred.get("notes", ""))

    _write_vault(vault_file, vault, password)
    click.echo(f"\nCredential '{cred['name']}' updated.")


# ── delete ───────────────────────────────────────────────────────────────────

@cli.command()
@click.argument("vault_file")
@click.argument("cred_id")
def delete(vault_file, cred_id):
    """Delete a credential by id."""
    password = _prompt_vault_password()
    vault    = _read_vault(vault_file, password)
    sec_key, cred = _find_credential(vault, cred_id)
    sec_name = vault["sections"][sec_key]["name"]
    click.confirm(
        f"Delete '{cred['name']}' from section '{sec_name}'?", abort=True
    )
    vault["sections"][sec_key]["credentials"].remove(cred)
    _write_vault(vault_file, vault, password)
    click.echo(f"Credential '{cred['name']}' deleted.")


# ── search ───────────────────────────────────────────────────────────────────

@cli.command()
@click.argument("vault_file")
@click.argument("query")
@click.option(
    "--show-passwords", "-p", is_flag=True, help="Reveal stored passwords."
)
def search(vault_file, query, show_passwords):
    """
    Search credentials by name, username, URL, or notes.

    The search is case-insensitive and matches partial strings.
    """
    password = _prompt_vault_password()
    vault    = _read_vault(vault_file, password)
    q = query.lower()

    hits = []
    for sec in vault["sections"].values():
        for cred in sec["credentials"]:
            haystack = " ".join([
                cred["name"],
                cred["username"],
                cred.get("url",   ""),
                cred.get("notes", ""),
            ]).lower()
            if q in haystack:
                hits.append((sec["name"], cred))

    if not hits:
        click.echo(f"No results for '{query}'.")
        return

    click.echo(f"\nFound {len(hits)} result(s) for '{query}':\n")
    for sec_name, cred in hits:
        click.echo(
            f"  [{sec_name}]  {_sid(cred['id'])}  "
            f"{cred['name']}  —  {cred['username']}"
        )
        if cred.get("url"):
            click.echo(f"               URL:   {cred['url']}")
        if show_passwords:
            click.echo(f"               Pass:  {cred['password']}")
        if cred.get("notes"):
            click.echo(f"               Notes: {cred['notes']}")
        click.echo()


# ── change-password ──────────────────────────────────────────────────────────

@cli.command("change-password")
@click.argument("vault_file")
def change_password(vault_file):
    """Re-encrypt the vault with a new password."""
    old = click.prompt("Current vault password", hide_input=True)
    vault = _read_vault(vault_file, old)
    new = click.prompt(
        "New password",
        hide_input=True,
        confirmation_prompt="Confirm new password",
    )
    _write_vault(vault_file, vault, new)
    click.echo("Vault password changed.")


# ────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    cli()
