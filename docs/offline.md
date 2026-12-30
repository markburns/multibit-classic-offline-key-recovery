# Running on an offline computer

Part of the [MultiBit `.key` password recovery](../README.md) docs.

Your `.key` and the password it protects are the whole prize, so the safest way
to do this is on a computer that never touches the internet. The password search
needs no network at all. Here's the air-gapped version:

1. **On your normal computer,** install hashcat, download this folder, and let
   the helper fetch `rockyou.txt` once (run it up to Step 2, then quit). Letting
   the helper do it is best, because it checks the download against the
   fingerprint in [`CHECKSUMS.txt`](../CHECKSUMS.txt). If you grab `rockyou.txt`
   by hand from another mirror instead, verify it yourself before you trust it:
   `shasum -a 256 rockyou.txt` (Mac) or `sha256sum rockyou.txt` (Linux) must
   print `6dfa76aa0e02303994fd1062d0ac983f0b69ece5474d85a5bba36362e19c1076`.
2. **Copy the whole folder** (helper, `rockyou.txt`, and your copied `.key`) to a
   USB stick. Also copy the hashcat installer for the offline machine.
3. **On an offline computer,** one with Wi-Fi off and the cable unplugged,
   install hashcat and run the helper from the stick. It generates the hash and
   does the whole search there. Nothing leaves that machine.
4. **Write the recovered password on paper.** Don't type it back into the online
   computer. Carry only the paper.
5. **Sweep on the offline machine, broadcast from a phone.** This keeps the
   computer offline for good; see below.

No second computer? At least switch Wi-Fi off while the search runs and while the
key or password is on screen. Turn it back on only to fetch the word list up
front and to send the coins at the end.

One residue to know about: once you've run it, the `tmp/` folder holds the
chunks you remember in plaintext, and if you carry the folder on a USB stick that
stick carries them too. Wipe `tmp/` when you're finished (the tool offers to, or
see [Wiping it all](everyday-use.md#wiping-it-all)), and don't reuse the stick
for anything else without wiping it first. On amnesic Tails this doesn't apply,
because nothing is written to disk.

## Broadcasting without putting the computer online

A signed transaction is **not secret**. It can only move the coins to the
destination you already picked, and it carries no private key. So you sign it on
the offline machine and carry just the signed transaction out. The computer never
connects.

1. **Sign offline.** Sweep in Electrum on the offline machine
   (`Wallet → Private keys → Sweep`). It builds and signs the transaction but
   can't broadcast, which is expected. In the transaction window, show it as a
   **QR code** (the QR button), or save it to the USB stick.
2. **Broadcast from a phone.** Install the **[Electrum Android app](https://electrum.org/#download)**
   on your phone (get it only from electrum.org or the official F-Droid/Play
   listing, and check the signature; fake Electrum apps exist). In the app,
   `Tools → Load transaction → Scan QR code`, point it at the screen, then
   Broadcast. The phone is the only thing that goes online.
3. **Check before you send.** The destination shown in the app must match your
   wallet's receive address, character for character.

No Android phone? Two fallbacks, both keeping the key offline:

- **USB file.** Save the signed transaction to the stick, open it on any online
  computer (Electrum: `Tools → Load Transaction → From file`, then Broadcast).
- **Block explorer.** Paste the signed transaction's raw hex into the
  **Broadcast Transaction** page, [mempool.space/tx/push](https://mempool.space/tx/push)
  (or Blockstream's equivalent), and click Broadcast. It isn't on the main
  dashboard; you need that page. No wallet needed.

Broadcasting through a public explorer shows that server your IP address
alongside the transaction. For real privacy, broadcast from your own Bitcoin node
instead (Bitcoin Core's `sendrawtransaction <hex>`, or Electrum pointed at your
own node), ideally over Tor. It's overkill for most people.

(iOS has no official Electrum app. Use the USB or block-explorer fallback.)

A QR holds one small transaction fine. A sweep from an address with many tiny
payments makes a larger transaction that may not fit one QR; use the USB file
then, which has no size limit and is still not secret.
