#!/usr/bin/env python3
"""Creates the token.json that lets RustFox AdminCP send email through Gmail.

Run it on your own computer (it opens a browser to sign in to Google), not on the server:

    pip install google-auth-oauthlib
    python3 gmail-token.py credentials.json

credentials.json is the "OAuth client ID" (type: Desktop app) downloaded from Google Cloud Console.
The script asks only for permission to SEND email (gmail.send): it can't read your mailbox.
Then upload the token.json it writes in RustFox AdminCP → Settings → Gmail. See docs/gmail.md.
"""
import sys
from pathlib import Path

SCOPES = ["https://www.googleapis.com/auth/gmail.send"]


def main() -> int:
    try:
        from google_auth_oauthlib.flow import InstalledAppFlow
    except ImportError:
        print("Missing library: run  pip install google-auth-oauthlib  and try again.")
        return 1
    creds_file = Path(sys.argv[1] if len(sys.argv) > 1 else "credentials.json")
    if not creds_file.is_file():
        print(f"{creds_file} not found. Download it from Google Cloud Console (OAuth client ID, Desktop app).")
        return 1
    flow = InstalledAppFlow.from_client_secrets_file(str(creds_file), SCOPES)
    # offline + consent: Google returns a refresh_token, needed to keep sending without signing in again
    creds = flow.run_local_server(port=0, access_type="offline", prompt="consent")
    if not creds.refresh_token:
        print("Google didn't return a refresh_token. Remove the app's access at "
              "https://myaccount.google.com/permissions and run the script again.")
        return 1
    out = Path("token.json")
    out.write_text(creds.to_json(), encoding="utf-8")
    try:
        out.chmod(0o600)
    except OSError:
        pass
    print(f"Done: {out.resolve()}")
    print("Upload it in RustFox AdminCP → Settings → Gmail, then delete it from this computer.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
