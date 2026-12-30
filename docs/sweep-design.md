# Sweep flow — design

The sweep moves real coins off the old, now-known private key. A mistake here can
lose the whole balance. This is the agreed model for how the tool should handle
it. It is a design note, not user-facing text.

## The scope line

**The tool does not perform the sweep.** Electrum, Tails and any hardware wallet
do. Everything past "here is your password and your private key" is third-party
software we don't control, and writing a full branched tutorial for it is
bottomless and rots the moment a menu moves.

So the tool owns a small, stable set of jobs, states a handful of principles that
don't change, and hands off to first-party docs for the mechanics. The
responsibility for the transaction sits with the person and those official docs —
not with a walkthrough we maintain.

### The tool owns (small, testable)

- Extract the hash from the `.key` **without stashing the `.key`** — read it from
  wherever it is (a USB stick), write only `hash.txt`.
- Crack → find the password.
- `--reveal`: a standalone, offline command that turns `.key` + password into the
  WIF, for use in the clean signing session.
- The plan screen, the principles, the links, and the warm close.

### The tool does NOT own

Per-wallet and per-OS click-by-click steps, QR vs USB vs Tor broadcast choices,
animated-QR for many-input transactions, the two-stick logistics in detail. These
live in the linked first-party guides, or are a one-line "if X, see that guide."

## The ordering bug (the one real defect to fix in code)

The current flow sends the person offline right after the password is found, then
tells them to use Electrum — which has to be downloaded and set up online. Prep
needs the internet, so it cannot come after "go offline." Correct order:

1. **Plan + prep — online.** Read the plan, set up the destination, get the tools.
2. **Commit — go offline.** Turn off wifi only once prep is done.
3. **Sign — offline.** Reveal the key, sweep, sign, verify, save the signed tx.
4. **Broadcast — back online.** The signed tx holds no key, so it's safe to send.

## The plan screen (shown before anything sensitive)

The point the author asked for: the person should have a plan, commit to it, and
only then disconnect. Before the password is even revealed, show one screen that:

- Lays out the four phases above in a few lines, so they know the whole route
  before they start.
- Lists what to have ready first (destination address written down; sweep tool
  installed; `.key` on a stick; if using Tails, the USB made and verified).
- Links the first-party docs (below).
- States the disclaimer plainly.
- Asks them to confirm they've read it and are ready, before continuing.

## Principles (short, stable — these don't rot)

- The `.key` is the crown jewel. Keep it off any online or untrusted machine
  except the few seconds of hash extraction. `hash.txt` is not the key, but with
  the password it decrypts to the first 32 characters of the first private key
  (finding 33 in the [security audit](security-audit.md)). So the machine that
  holds it stays offline from the moment the password is found until the coins
  have moved.
- Reveal and sweep the key only in a clean, offline environment.
- Verify the destination address before signing. Check the TOTAL fee, in BTC and
  your own currency, before sending — a mistyped fee is gone for good.
- The signed transaction holds no key; broadcasting it is safe.
- A hardware wallet removes most of the hard parts. It's the biggest single
  safety upgrade, and worth stating once — without nagging someone who's decided.

## The disclaimer (the exit route)

Plain words, in the flow, reinforcing the LICENSE's no-warranty terms: this tool
finds your password and hands you to the official wallet and Tails documentation.
The transaction is yours to make and to check. Follow the linked guides, verify
every address and fee yourself, and understand that the author provides no
warranty and cannot be responsible for the move. Pointing at first-party docs is
what keeps the responsibility chain honest — the person follows Electrum's and
Tails' own instructions, not a script of ours that could be blamed.

## First-party docs to link

- Electrum — sweep a private key (Wallet ▸ Private keys ▸ Sweep):
  https://electrum.readthedocs.io/en/latest/faq.html
- Electrum on Tails (the bundled Electrum is old; this covers current):
  https://electrum.readthedocs.io/en/latest/tails.html
- Tails — Electrum guide (open it, Persistent Storage, back up the seed outside
  Tails): https://tails.net/doc/anonymous_internet/electrum/
- Tails — download, verify, install to USB: https://tails.net/

## Build plan

Small changes, test-first against `test_recover_flow.py`:

1. `--reveal` offline command (`.key` + password → WIF), and make hash extraction
   read the `.key` from a given path without copying it.
2. Replace the current sweep walkthrough with: the plan screen, the principles,
   the disclaimer, the links. Keep the one non-negotiable on the main path (verify
   address; read the total fee). Drop the branched per-case steps.
3. Fix the phase ordering so prep comes before "go offline."

## Deliberately out of scope (write "see the linked guide" instead)

Animated/multi-part QR for many-input transactions, exact Electrum/Sparrow menu
paths, Tor-vs-USB-vs-QR broadcast mechanics, two-stick logistics. If people
actually get stuck on one of these, revisit it then — not pre-emptively.
