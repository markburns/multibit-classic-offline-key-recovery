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
   USB stick. Also copy hashcat for the offline machine. For Linux or Windows
   that is the download from hashcat.net, which runs from the folder you
   unpack it into and needs no installer. A Linux machine that has no OpenCL
   driver needs one too, and has to get it before it goes offline
   ([the README's install step](../README.md#quick-start)). The
   offline machine will run what is on that stick, so this step trusts your
   normal computer. Checking the copy with git on the other side does not
   help, because the copy brings its own git data
   ([why](trust.md#run-the-commit-you-read)). If your normal computer may not
   be clean, see the last paragraph of this page.
3. **On an offline computer,** one with Wi-Fi off and the cable unplugged,
   put hashcat in place and run the helper from the stick. It generates the
   hash and does the whole search there. Nothing leaves that machine.
4. **Write the recovered password on paper.** The helper has you type it back
   once, on that same offline machine, to check your copy, and then offers to
   wipe what it kept there. After that the paper is the only copy
   ([more](moving-your-coins.md)). Never type it into the online computer.
   Carry only the paper.
5. **Sign on the offline machine; let an online one do the rest.** This keeps
   the computer that holds the key offline for good; see below.

No second computer? Use one computer in two roles. Its everyday system is the
online machine, and [Tails](https://tails.net/) started from a USB stick is the
offline one; you restart between them. Tails starts on most PCs and some older
Intel Macs, and on
[no Mac with an Apple chip](https://tails.net/doc/about/requirements/) (M1 or
later). It keeps nothing when it shuts down, so the wallet holding the key is
gone after each restart, and you unlock the key again with `sh run.sh --reveal`
when you come back to sign
([the steps](moving-your-coins.md#moving-your-coins-the-sweep)). Without Tails
there is no way to keep the key off a networked system, so at least switch Wi-Fi
off while the search runs and while the key or password is on screen.

If the clean machine is there because your everyday one may not be clean, get
the tool onto it from the source. A copy carried over from the everyday machine
is only as clean as that machine. Download it again on the clean one, then take
it offline before you run `sh run.sh --reveal`. Your `.key` file is fine to
carry on a stick: it opens only with the password, and the password travels on
paper.

One residue to know about: once you've run it, the `tmp/` folder holds the
chunks you remember in plaintext, and if you carry the folder on a USB stick that
stick carries them too. Wipe `tmp/` when you're finished (the tool offers to, or
see [Wiping it all](everyday-use.md#wiping-it-all)), and don't reuse the stick
for anything else without wiping it first. On amnesic Tails this doesn't apply,
because nothing is written to disk.

## Signing without putting the computer online

The machine that holds the key never needs a network, and the machine that has
one never needs the key. That works because of two facts.

An **unsigned transaction is not secret**. It names the coins to spend, where
they go and the fee, and nothing else. A machine that knows only your old
address can write one, because finding the coins takes the address and the
blockchain, and no key.

A **signed transaction is not secret either**. It can only move the coins to the
destination already written into it, and it carries no private key.

So the two files cross between the machines on a USB stick, and the key stays
where it is:

1. **Online: write it.** A watching-only wallet made from your old address
   finds the coins and writes the transaction. Save it to the stick as a file.
2. **Offline: check it, then sign it.** The wallet that holds the key loads the
   file. Read the destination and the fee on this machine, because the online
   one could have written anything. Sign, and save the signed file.
3. **Online: send it.** The watching-only wallet loads the signed file and
   broadcasts it.

[Moving your coins](moving-your-coins.md#moving-your-coins-the-sweep) has the
steps in Electrum, and the helper paces you through them. Electrum's own name
for the arrangement is
[cold storage](https://electrum.readthedocs.io/en/latest/coldstorage.html).

Electrum's one-step `Wallet → Private keys → Sweep` is no use on the offline
machine. It asks a server which coins the key holds, and offline there is no
server to ask.

Open nothing else from that stick on the offline machine, and don't reuse it
for anything until it has been wiped.

### Other ways to send the signed transaction

The online wallet that wrote the transaction is the natural one to send it.
Two fallbacks, both keeping the key offline:

- **Block explorer.** Paste the signed transaction's raw hex into the
  **Broadcast Transaction** page, [mempool.space/tx/push](https://mempool.space/tx/push)
  (or Blockstream's equivalent), and click Broadcast. It isn't on the main
  dashboard; you need that page. No wallet needed.
- **A phone.** Show the signed transaction as a QR code and scan it with a
  wallet app that can broadcast one. A QR code is fine for a signed
  transaction. It is the unsigned one that must travel as a file, because the
  QR code drops the data the offline wallet needs to check the fee.

Broadcasting through a public explorer shows that server your IP address
alongside the transaction. For real privacy, broadcast from your own Bitcoin node
instead (Bitcoin Core's `sendrawtransaction <hex>`, or Electrum pointed at your
own node), ideally over Tor. It's overkill for most people.
