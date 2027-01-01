# Security

## Never post your recovery files

Do not attach or paste any of these anywhere, including an issue on this
repository:

- your `.key` file, or any wallet file
- your password, or the chunks of it you remember
- anything from the tool's working folder `tmp/`, including `hash.txt`,
  `frags.txt` and `runlog.txt`

`hash.txt` alone lets anyone run the same search you are running, and the
password it yields opens most of your first private key. Nobody needs these
files to help you. Anyone who asks for them is trying to take the coins.

This tool is published only at
<https://github.com/markburns/multibit-classic-offline-key-recovery>.
The author will not contact you first, and will never ask for a file or offer
to run a recovery for you.

## Reporting a weakness in the tool

Use "Report a vulnerability" under this repository's Security tab, which opens
a private report that only the maintainer sees. Please include the commit you
looked at and the steps that show the problem, with a forged wallet
(`demo/forge_wallet.py` makes one) in place of a real one.

A problem that puts nobody's coins at risk can go in an ordinary issue.

[docs/security-audit.md](docs/security-audit.md) lists what has been reviewed,
what was found and what remains open.
