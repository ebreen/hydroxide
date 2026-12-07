# hydroxide

[![Casual Maintenance Intended](https://casuallymaintained.tech/badge.svg)](https://casuallymaintained.tech/)

A third-party, open-source ProtonMail bridge. For power users only, designed to
run on a server.

> **Fork attribution:** This repository is a fork of upstream
> [emersion/hydroxide](https://github.com/emersion/hydroxide) (MIT licensed),
> extended with strict single-address isolation (`-only-address`) and Docker
> packaging.

hydroxide supports CardDAV, IMAP and SMTP.

Rationale:

* No GUI, only a CLI (so it runs in headless environments)
* Standard-compliant (we don't care about Microsoft Outlook)
* Fully open-source

Feel free to join the IRC channel: #emersion on Libera Chat.

## How does it work?

hydroxide is a server that translates standard protocols (SMTP, IMAP, CardDAV)
into ProtonMail API requests. It allows you to use your preferred e-mail clients
and `git-send-email` with ProtonMail.

    +-----------------+             +-------------+  ProtonMail  +--------------+
    |                 | IMAP, SMTP  |             |     API      |              |
    |  E-mail client  <------------->  hydroxide  <-------------->  ProtonMail  |
    |                 |             |             |              |              |
    +-----------------+             +-------------+              +--------------+

## Setup

### Go

hydroxide is implemented in Go. Head to [Go website](https://golang.org) for
setup information.

### Installing

Start by building hydroxide:

```shell
go build ./cmd/hydroxide
```

Then you'll need to login to ProtonMail via hydroxide, so that hydroxide can
retrieve e-mails from ProtonMail. You can do so with this command:

```shell
hydroxide auth <username>
```

Once you're logged in, a "bridge password" will be printed. Don't close your
terminal yet, as this password is not stored anywhere by hydroxide and will be
needed when configuring your e-mail client.

Your ProtonMail credentials are stored on disk encrypted with this bridge
password (a 32-byte random password generated when logging in).

## Usage

hydroxide can be used in multiple modes.

> Don't start hydroxide multiple times, instead you can use `hydroxide serve`.
> This requires ports 1025 (smtp), 1143 (imap), and 8080 (carddav).

### SMTP

To run hydroxide as an SMTP server:

```shell
hydroxide smtp
```

Once the bridge is started, you can configure your e-mail client with the
following settings:

* Hostname: `localhost`
* Port: 1025
* Security: none
* Username: your ProtonMail username
* Password: the bridge password (not your ProtonMail password)

### CardDAV

You must setup an HTTPS reverse proxy to forward requests to `hydroxide`.

```shell
hydroxide carddav
```

Tested on GNOME (Evolution) and Android (DAVDroid).

### IMAP

⚠️  **Warning**: IMAP support is work-in-progress. Here be dragons.

For now, it only supports unencrypted local connections.

```shell
hydroxide imap
```

## Single-Address Isolation (`-only-address`)

If your ProtonMail account has multiple addresses or aliases and you want to
expose **only one** address to an IMAP/SMTP client (for example, a dedicated
bot or service address), pass `-only-address <email>` or set the
`HYDROXIDE_ONLY_ADDRESS` environment variable:

```shell
# Recommended: disable CardDAV when isolating a single address
hydroxide -disable-carddav serve -only-address bot@example.com

# Also supported on standalone imap and smtp subcommands (or as a global flag)
hydroxide imap -only-address bot@example.com
hydroxide smtp -only-address bot@example.com

# Environment variable fallback (CLI -only-address takes precedence when both are set)
HYDROXIDE_ONLY_ADDRESS=bot@example.com hydroxide -disable-carddav serve
```

### Isolation Guarantees (Fail-Closed)

* **Address validation**: On IMAP and SMTP login, the configured email is
  resolved case-insensitively against the account's ProtonMail addresses and
  must be enabled (`Status == AddressEnabled`, `Receive != 0`). If the address
  is missing or disabled, authentication fails closed and no mailbox or SMTP
  session is granted.
* **IMAP isolation**:
  * Sync requests filter by `AddressID` on `/messages`, and client-side checks
    verify `msg.AddressID == allowedAddressID` on every cached/returned message.
  * Account-wide `/messages/count` and event `MessageCounts` are never used;
    `STATUS` message and unseen counts are computed exclusively from messages
    belonging to the allowed address.
  * Event updates (`EventCreate`, `EventUpdate`, `EventUpdateFlags`,
    `EventDelete`) for other `AddressID`s are ignored and never written to the
    local database or emitted to IMAP clients.
  * Local BoltDB cache files are scoped per allowed `AddressID` so full-account
    caches are never mixed with isolated caches.
  * Read (`GetMessage`) and mutation (`STORE`, `COPY`, `MOVE`, `EXPUNGE`)
    operations fail closed if a message outside the allowed `AddressID` is
    referenced.
  * `APPEND` (creating drafts) is forced to use the allowed `AddressID` and
    fails closed if the target address or its private key is unavailable.
* **SMTP isolation**:
  * Any `MAIL FROM` that does not match `-only-address` (case-insensitive) is
    rejected with SMTP `550 5.7.1`.
  * MIME `From:` header and Proton draft/sender resolution are also strictly
    restricted to the allowed address.

### Security Notes

* **Disable CardDAV (`-disable-carddav`)**: Proton contacts are account-wide
  and are **not** isolated by `-only-address`. When running `hydroxide serve`
  with `-only-address` and without `-disable-carddav`, hydroxide logs a warning
  and recommends passing `-disable-carddav`.
* **Account-level folder/label names**: ProtonMail custom folder and label
  names are account-wide metadata. Messages inside them remain strictly
  filtered to `-only-address`, so folders with no mail for that address appear
  empty.
* **Bridge credentials**: The bridge password unlocks the ProtonMail session
  stored in `auth.json`. Keep `auth.json` and the bridge password scoped to the
  isolated hydroxide process and never expose the `auth.json` file to untrusted
  clients.

## Docker

Build the multi-stage container image:

```shell
docker build -t hydroxide .
```

Authenticate your ProtonMail account once into a persistent volume (save the
printed bridge password):

```shell
docker run -it --rm \
  -v hydroxide-config:/home/hydroxide/.config/hydroxide \
  hydroxide auth <username>
```

Run hydroxide with single-address isolation (IMAP + SMTP only, CardDAV disabled):

```shell
docker run -d --name hydroxide \
  -v hydroxide-config:/home/hydroxide/.config/hydroxide \
  -e HYDROXIDE_ONLY_ADDRESS=bot@example.com \
  -p 127.0.0.1:1025:1025 \
  -p 127.0.0.1:1143:1143 \
  hydroxide \
  -smtp-host 0.0.0.0 \
  -imap-host 0.0.0.0 \
  -disable-carddav \
  serve
```

## Contributing

Upstream project: [emersion/hydroxide](https://github.com/emersion/hydroxide)
([casually maintained]).

Also see [CONTRIBUTING.md].

## License

MIT (see [LICENSE](LICENSE)).

[casually maintained]: https://casuallymaintained.tech/
[CONTRIBUTING.md]: https://github.com/emersion/.github/blob/main/CONTRIBUTING.md
