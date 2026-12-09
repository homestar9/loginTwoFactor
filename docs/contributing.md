# Contributing

## What you need

- [CommandBox](https://commandbox.ortusbooks.com/) 6 or later.
- The test harness installs `cblogin` from ForgeBox so the tests can run the real login flow.
- A Microsoft SQL Server database for the SQL storage tests.

## Set up

```bash
box run-script install:dependencies
```

Copy `.env.example` to `.env` and fill in the database details. The tests create the three
`twoFactor*` tables in that database when they are missing, and touch nothing else.

Optionally, set `TWILIO_TEST_ACCOUNT_SID` and `TWILIO_TEST_AUTH_TOKEN` to your Twilio
**test** credentials (Console, Account, API keys & tokens). `SendersSpec` then sends through
Twilio's real API, which checks the request but sends no text and charges nothing. Without
them those specs are skipped. Restart the server after changing `.env`.

## Run the tests

Every engine uses the same port, so only one can run at a time.

```bash
box run-script start:lucee6      # or start:2023, start:boxlang
```

Then open `http://localhost:55731/tests/runner.cfm`. Add `?reporter=text` for plain text,
or `?bundles=tests.specs.unit.TotpSpec` for one bundle.

To run the whole suite on Adobe 2023, BoxLang 1 and Lucee 6, one after another:

```bash
box run-script test:engines
```

A change is not finished until that passes on all three.

## Try it with a real authenticator app

Start a server and open `http://localhost:55731/enrol`. The page sets up the harness user
`twofactor@domain.com` (password `twoFactorPassword`) and shows a QR code to scan. Then log
in at `/login/`.

The same page sets up email and text message codes. The harness sends nothing: emails stay
in cbmailservices' memory mailer and texts in `CapturingSender`. Every code "sent" appears
in the **Harness outbox** at the bottom of `/enrol`, which is where to read one while
logging in. A server restart clears it.

To try a real text message, point the harness at Twilio for a moment: in
`test-harness/config/Coldbox.cfc`, remove `senders` and add your `twilio` settings. Do not
commit them.

The QR code is drawn by `test-harness/includes/js/qrcode.js`, a copy of
[qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) 1.4.4 (MIT). It is
part of the harness only and is not in the installed package.

## Releasing

Releases use [commandbox-release](https://github.com/homestar9/commandbox-release). The
settings are in `release.json`. Write your changes under `[Unreleased]` in `CHANGELOG.md`.

```bash
box release check      # find problems that would stop a release
box release package    # build and check the zip only
```
