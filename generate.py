"""Run locally; never commit the output, tokens, or generated SQL."""
import hashlib
import secrets
import sys
if len(sys.argv) != 2 or sys.argv[1] not in ("phone", "alice"):
    raise SystemExit("Usage: python generate.py phone|alice")
if sys.argv[1] == "phone":
    token = secrets.token_hex(32)
    print("Phone token (enter ONLY in Scriptable):", token)
    print("PHONE_HASH (Cloudflare secret):", hashlib.sha256(token.encode()).hexdigest())
else:
    code = secrets.token_urlsafe(24)
    digest = hashlib.sha256(code.encode()).hexdigest()
    print("Setup code (enter ONLY on your /setup page):", code)
    print("SQL for D1 console (new setup only):")
    print(f"INSERT INTO alice_link (id,setup_hash,setup_expires) VALUES(1,'{digest}',unixepoch()+3600);")
