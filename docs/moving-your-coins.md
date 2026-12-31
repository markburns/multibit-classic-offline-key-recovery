# If it finds your password

Part of the [MultiBit `.key` password recovery](../README.md) docs.

The helper shows it on screen and **does not save it to any file**. Write it down
on paper, then move your coins. Treat the password as compromised from here on;
it's been typed into tools.

## Moving your coins (the sweep)

A sweep is one transaction that empties the old key into a wallet **you** control.
The old key signs once, in memory; what matters is where the coins land.

1. **Send them to a hardware wallet, safest by far.** A hardware wallet keeps its
   keys on the device, so this computer never sees them; if the machine is ever
   compromised, the coins stay safe (a fresh software wallet on this machine would
   not). You only need its **receive address** to sweep into it. Set it up and
   write its recovery seed on paper, kept offline. No hardware wallet yet? A
   brand-new [Electrum](https://electrum.org) wallet works, but it's only as safe
   as this computer; treat it as temporary and move to a hardware wallet when you
   can.
2. **Get your private key.** The helper offers to show it on screen, WIF format,
   starting `L`, `K`, or `5`, decrypted from your `.key` with the password you
   just found. It's shown only, never saved.
3. **Sweep it in Electrum.** Open Electrum on your hardware wallet (or the new
   one); its own receive address becomes the destination. `Wallet → Private keys →
   Sweep`, paste the key, set a fee (see below), then `Finalize → Sign → Broadcast`.
   Check the destination is your wallet before you broadcast.
4. **Wait for a confirmation.** The bitcoin is then out of the old wallet, but
   the old key is still worth guarding: see
   [After the sweep](#after-the-sweep-keep-the-old-key-secret).

If you're keeping the machine offline, sign the sweep here and broadcast it
elsewhere: see [Broadcasting without putting the computer online](offline.md#broadcasting-without-putting-the-computer-online).

**Setting a fee (read this for an old wallet).** Don't just accept a prefilled
number. The fee pays for the transaction's *size*, not the amount you're moving.
Old coins often sit in several pieces, so the sweep is larger and the fee higher
than you'd expect. Electrum's estimate follows the live network; use it as your
anchor, and check the going sat/vByte rate at
[mempool.space](https://mempool.space). If you're not in a hurry, a low-priority
rate is cheaper and the coins still arrive. Turn on **Replace-By-Fee (RBF)** if
offered, so a too-low fee can be bumped rather than stuck. Before you finalise,
read the **total fee in BTC and in your own currency**; it should be a few units
of currency, not a big slice of the balance. A fee set too low only waits (or you
bump it), but a fee set too high is gone for good. When unsure, lean low and be
ready to bump.

## After the sweep: keep the old key secret

The sweep moves your bitcoin and nothing else. Bitcoin Cash split off from
Bitcoin on 1 August 2017 and copied every balance as it stood that day. If your
coins were at the old address before then, the same key also controls the same
amount of Bitcoin Cash, and a few smaller coins that split off later did the
same. A MultiBit Classic wallet is old enough that this probably applies to
yours.

So the `.key` file and its password are still worth stealing after the sweep.
Keep both as private as before, and let the tool wipe its working files when it
offers.

If you want those coins, claim them only after the bitcoin sweep has confirmed.
Claiming means putting the key into other software, and once the bitcoin has
moved, that key has only the fork coins left to lose. Use the coin's own wallet,
on the offline machine if you can. Sites and apps that offer to claim fork coins
for you in exchange for your key are a common way to lose them.
