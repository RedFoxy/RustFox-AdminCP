# Sending email through Gmail

RustFox AdminCP needs to send email for two things: confirming users' addresses and password resets.
If you don't have an SMTP server, you can use a Gmail or Google Workspace account. The panel talks to
the Gmail API with a token that can only **send** mail. It can't read your inbox.

You do this once, and it takes about ten minutes. Most of it happens in Google Cloud Console.

*Versione italiana: [gmail.it.md](gmail.it.md)*

## 1. Create a Google Cloud project

1. Go to <https://console.cloud.google.com/> and sign in with the account that will send the emails.
2. At the top, open the project picker and choose **New project**. Any name works, for example "RustFox mail".
3. With the project selected, open **APIs & Services → Library**, search for **Gmail API** and press **Enable**.

## 2. Set up the consent screen

1. Open **APIs & Services → OAuth consent screen** (in the new console it's called **Google Auth Platform**).
2. User type:
   - **Internal** if it's a Google Workspace account (only people in your organization can use it).
     This is the simplest option.
   - **External** for a personal @gmail.com account.
3. Fill in the app name (e.g. "RustFox AdminCP") and your email address, then save.
4. With **External**, add your own address under **Test users**. Then go to **Publishing status** and
   press **Publish app** to move it to "In production". If you skip this, Google lets the token expire
   after 7 days and email stops working. You don't need Google's verification for your own account:
   during sign-in you'll just see a "Google hasn't verified this app" warning, which you can get past
   with **Advanced → Go to …**.

## 3. Create the OAuth client

1. Open **APIs & Services → Credentials → Create credentials → OAuth client ID**.
2. Application type: **Desktop app**. Name: whatever you like.
3. Press **Create**, then **Download JSON**. Rename the file to `credentials.json`.

## 4. Generate token.json on your computer

On your own PC (not on the server, because a browser has to open), with Python 3 installed:

```bash
pip install google-auth-oauthlib
python3 gmail-token.py credentials.json
```

`gmail-token.py` is in the `scripts/` folder of this repository. A browser page opens: sign in with
the sending account and allow "Send email on your behalf". The script then writes `token.json` in the
current folder.

## 5. Upload it to the panel

1. In RustFox AdminCP open **Settings**. In the **Gmail** box, choose `token.json` and press **Upload token**.
   The file is saved on the server as `data/gmail/token.json`, readable only by the container, and the
   panel never shows it again.
2. Under **Outgoing email** set **Send email with** to **Gmail (Google API)**. Set **Sender** to the
   account's address (or one of its "Send mail as" aliases), e.g. `RustFox AdminCP <you@gmail.com>`.
   Save.
3. Press **Send me a test email**.

Once it works, delete `token.json` and `credentials.json` from your PC. Anyone who has them can send
mail as that account.

## If something goes wrong

- **"Google refused the token (HTTP 400)"**: the token was revoked or has expired. The usual cause is
  an app left in "Testing" (step 2.4). Publish the app, run the script again and upload the new token.
- **"Gmail refused the message (HTTP 403)"**: the Gmail API isn't enabled in the project (step 1.3),
  or the sender isn't the account (or an alias of the account) that created the token.
- **No refresh_token**: remove the app's access at <https://myaccount.google.com/permissions> and run
  the script again.
- To stop using Gmail, press **Remove token** in Settings and revoke access at
  <https://myaccount.google.com/permissions>.

Gmail's sending limits apply: about 500 emails a day for a free account and 2,000 for Workspace.
That's plenty for this panel.
