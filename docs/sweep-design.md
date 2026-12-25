# Sweep flow — design

The sweep is the part of this tool that moves real coins off the old, now-known
private key. A mistake here can lose the whole balance. This document is the
agreed model for how the sweep should work, so the moving pieces are clear
before the code changes. It is a design note, not user-facing text.

## What's wrong with the current flow

1. **The phases are out of order.** It sends the person offline right after the
   password is found, *then* tells them to use Electrum — but Electrum has to be
   downloaded and installed, and the destination (hardware wallet, exchange
   address) set up, all of which need the internet. Followed literally on one
   machine, you end up offline with the key on screen and no tool to use it.

2. **Destination and signing tool are conflated.** "Open your destination wallet
   in Electrum" is only true for some destinations. A hardware wallet or an
   exchange address is never "opened in Electrum."

3. **The destination answer barely changes the steps**, so the question looks
   like it matters and then doesn't.

4. **The key is revealed before the tool is introduced.**

5. **Walls of text at the worst moments** — the fee screen is six bullets then a
   single "press Enter," for a step where a mistake is unrecoverable.

## The model: three phases

Moving coins off a raw WIF key is always the same shape, whatever the
destination:

- **Phase 1 — Prep (online, unhurried, while the search runs).** Nothing
  sensitive on screen. Set up the destination and write down a **receive address
  you control**. Install and verify the sweep tool on the machine that will
  sign. The search takes minutes to hours; this is what that time is for.
- **Phase 2 — Sign (offline).** Disconnect the signing machine. Reveal the WIF
  (on screen only). Build and sign one transaction: sweep the old key, send to
  your address. Verify the address. Do **not** broadcast yet.
- **Phase 3 — Broadcast (needs network).** The signed transaction holds no
  private key, so move it to a networked device (QR or USB) or reconnect, and
  send it. Then retire the old wallet and password.

Two separate protections, often confused:

- A **hardware wallet** protects the *destination*: the coins end up under a
  seed that was never on the computer, so they're safe even if the signing
  machine is compromised.
- A **second, offline machine** protects the *key while signing*: the WIF is
  never entered on an internet-connected machine.

They are independent. The honest advice depends on which the person has.

## The two questions that tailor everything

Asked once, during the planning step that already runs at the start (so prep can
happen during the search), and stored in `recover-prefs.json`:

- `machines`: `one` or `two` — can you keep a second computer offline?
- `hardware_wallet`: `have` / `will_get` / `no`

A third, chosen in prep and stored: `sweep_tool` = `electrum` or `sparrow`.

These drive the prep checklist, the destination setup, the sign steps, and the
wording — so the answer is never ignored.

## Safest path per case

The *signing machine* is wherever the WIF is entered. The *destination seed
location* decides whether the coins are safe once swept.

### Two machines + hardware wallet — the ideal (air-gap)

- Offline machine runs the sweep tool and signs. Destination = a receive address
  from the hardware wallet, verified on the device's own screen. Online machine
  broadcasts.
- The WIF never touches an online machine; the coins land under the hardware
  seed. Nothing better without specialist kit.

### Two machines, no hardware wallet

- Pick one machine to be the offline signer. Install the sweep tool while it's
  still online, then disconnect it for the duration.
- Destination = a new wallet created **on the offline signer** (its seed never
  touches the online machine); write the seed on paper.
- Sign offline → move the signed tx by USB/QR to the online machine → broadcast.

### One machine + hardware wallet

- Prep online: set up the hardware wallet, back up its seed on paper, get a
  receive address, install the sweep tool.
- Disconnect. Sweep the WIF → the hardware wallet's address, verifying the
  address on the device. Reconnect, broadcast.
- Residual risk, stated plainly: the WIF is briefly on an internet-capable
  machine during signing. Disconnecting blocks remote exfiltration, but local
  malware could still read it. The hardware wallet protects the destination, not
  the signing exposure.

### One machine, no hardware wallet — the weakest, and the most common

Most people git-cloned this onto their everyday online laptop. We can't invent a
second machine or a device for them. Give the best achievable path and be honest
about what's left at risk.

- **Preferred:** boot a clean OS from a USB stick (e.g. Tails) to sign. The
  everyday OS and anything on it aren't running. Install the sweep tool in that
  session, generate a brand-new destination wallet there (write its seed down),
  sign offline, save the tx, reboot to broadcast.
- **If they won't use a live USB:** disconnect during signing, send to a
  brand-new wallet whose seed you generated offline, verify the address, move
  fast. Say clearly that malware on this one machine is the real danger, and
  that a cheap hardware wallet is the single biggest safety upgrade.

## Pacing

- One idea per beat, each with its own Enter. No multi-bullet dumps before a
  prompt.
- Deep detail — fee mechanics, RBF, why old wallets fan out into many inputs,
  broadcast privacy and Tor — goes behind an opt-in ("More on fees? [y/N]"), so
  the default path is short and a nervous reader isn't drowning. The one
  non-negotiable fee check (read the TOTAL fee in BTC and your own currency
  before finalising) stays on the main path.

## Open questions

- Sparrow's exact sweep path (menu, how it takes a WIF) — verify against the
  current Sparrow before writing those steps.
- For the one-machine-no-hardware case: how hard to push Tails vs just offer it.
- How strongly to recommend buying a hardware wallet (it's the biggest lever,
  but we shouldn't nag someone who's made their choice).

## Build plan

Once this model is agreed: implement test-first. The flow harness in
`test_recover_flow.py` already drives scripted keystrokes through the real
prompts, so each case path gets a flow test — prep before offline, the right
destination setup per answer, the key revealed only after the tool is
introduced, the opt-in detail — before the sweep code is rewritten against them.
