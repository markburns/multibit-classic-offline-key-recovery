# If it finds your password

Part of the [MultiBit `.key` password recovery](../README.md) docs.

The helper shows it on screen and **does not save it to any file**. Write it down
on paper, then move your coins. Treat the password as compromised from here on;
it's been typed into tools.

**The paper ends up as the only copy.** Have a pen and paper ready before the
search starts. Once you have written the password down, the helper asks you to
type it back from the paper, hidden as you type, and tells you whether your
copy is right. If it is not, it can show the password again so you can find
the slip. Then it wipes its working folder, which holds everything on that
computer that could find the password again: your chunks, the hash and the
record of which search found it. From then on, losing the paper or having one
character of it wrong means running the search again from nothing.

You can skip the check by pressing Enter, and you can say no to the wipe. With
the paper unchecked the wipe is not the default: the helper says so in red and
leaves the folder unless you answer yes. Keeping the folder keeps a way back
to the password, for you and for anyone else who gets hold of it.

Copy it exactly as shown. A space at the start or the end of a password would
not show on screen, so the helper writes each one as `\x20`. A character that
shows as nothing, and a byte that cannot be typed, are written the same way:
`\x` and two more characters for each byte. Write those four characters down
as they are. Typed back that way, the helper reads each as the one byte it
stands for.

## Moving your coins (the sweep)

A sweep is one transaction that empties the old key into a wallet **you** control.
The old key signs once; what matters is where the coins land.

Making that transaction takes two things: the key, and a look at the blockchain
to find the coins it can spend. A wallet's own Sweep command does both at once,
so it only works on a machine that is online, and the key should not be on one.
The safe way splits the job between two machines:

| Machine                                | Holds                | Does                                           |
|----------------------------------------|----------------------|------------------------------------------------|
| Offline: the one you unlock the key on | the private key      | checks the transaction and signs it            |
| Online: any other computer             | the old address only | finds the coins, writes the transaction, sends |

Electrum calls this [cold storage](https://electrum.readthedocs.io/en/latest/coldstorage.html),
and the helper walks you through it one step at a time.

Only one computer? Its everyday system can be the online machine and
[Tails](https://tails.net/) the offline one; you restart between them. That
needs a computer Tails can start on: most PCs and some older Intel Macs, and
[no Mac with an Apple chip](https://tails.net/doc/about/requirements/) (M1 or
later). Tails keeps nothing when it shuts down, and that includes the wallet
holding the key. So each time you come back to Tails you unlock the key again
with `sh run.sh --reveal` and put it into a new wallet. That happens twice:
once to read off the old address, and once to sign. The `.key` file and the
password on paper are all you need to carry between restarts.

1. **Decide where the coins go, before you go offline.** A hardware wallet is
   safest by far. It keeps its keys on the device, so no computer ever sees
   them. You only need its **receive address**; write it on paper. No hardware
   wallet yet? A brand-new [Electrum](https://electrum.org) wallet works, but
   it's only as safe as the computer it is on; treat it as temporary and move
   to a hardware wallet when you can.
2. **Unlock your private key, offline.** The helper shows it on screen, WIF
   format, starting `L`, `K`, or `5`, decrypted from your `.key` with the
   password you just found. It's shown only, never saved.
3. **Put the key into a wallet on the offline machine.** In Electrum, start a
   new wallet and choose *Import Bitcoin addresses or private keys*, then paste
   the key. Set a password when it asks, because that wallet's file now holds
   the key. The helper wipes the key off the screen once it's in. The new
   wallet shows your old address, the one starting with `1`.
4. **Give the online machine that address.** An address is public, so paper or
   a USB stick is fine. On the online machine, make a second wallet the same
   way, pasting the address where the key went. Electrum calls it
   watching-only: it shows your balance and cannot spend it. Write the
   balance down; you check the transaction against it in step 6.
5. **Write the transaction online.** In the watching-only wallet, send the whole
   balance to your receive address and set a fee (see below). Preview it
   instead of sending, and save it to a file on a USB stick. Use a file and not
   a QR code: the QR code leaves out the earlier transactions, and without them
   the offline wallet cannot check the fee.
6. **Check it and sign it offline.** Load the file into the offline wallet
   (`Tools → Load transaction → From file`). What that machine shows is what
   you are signing, and the online machine could have written anything. The
   helper stops at four checks and won't go on until each is a yes:
   - The destination matches your receive address, character for character.
   - It pays that one address and no other. A second output sends part of
     your coins somewhere else.
   - The amount plus the fee comes to the whole balance you wrote down.
     Anything left out stays at the old address, where it is easy to forget.
   - The total fee is the one you chose. If the wallet warns that it could
     not verify the fee, don't sign.

   Then sign, and save the signed transaction back to the stick.
7. **Broadcast it online.** Load the signed file into the watching-only wallet
   and press Broadcast. A signed transaction holds no key and can only do what
   you just checked.
8. **Wait for confirmations, then delete the offline wallet** you made from the
   key (`File → Delete`), and only then let that machine back online. The old
   key is still worth guarding: see
   [After the sweep](#after-the-sweep-keep-the-old-key-secret).

The exact buttons move between Electrum versions (saving a transaction is under
*Export* in older ones and *Share* in newer ones), so follow Electrum's guide
for the clicks and use the list above for what each step has to achieve.

### Getting a real copy of Electrum

Fake copies of Electrum have stolen coins, and a fake one on the offline
machine would be handed your key. Download it from
[electrum.org](https://electrum.org) and nowhere else: type the address, and
don't follow an advert or a search result. Then check the download's signature
before you open it, as
[Electrum's guide](https://electrum.readthedocs.io/en/latest/gpg-check.html)
describes:

```
gpg --verify Electrum-X.Y.Z.tar.gz.asc Electrum-X.Y.Z.tar.gz
```

gpg names the key that made the signature. On 2027-01-01 electrum.org and that
guide both gave the fingerprint of ThomasV's key as
`6694 D8DE 7BE8 EE56 31BE D950 2BD5 824B 7F94 70E6`. Read it from electrum.org
yourself as well, since a page like this one can be out of date. The Electrum
inside Tails came with Tails, so checking Tails covers it.

### Why not just use Sweep?

Electrum has a one-step command for this, `Wallet → Private keys → Sweep`. It
asks a server which coins the key holds, so it cannot run on an offline machine.
Using it means typing the key into a computer that is on the internet, at the
moment the key is worth the most. If that computer has malware on it, the
malware can move the coins first.

It is the quicker way, and some people will choose it. If you do, do it only on
Tails started fresh for the purpose: unlock the key there offline, then connect
and sweep straight away. The key is then on a networked machine for a few
minutes, but on a clean system that forgets everything when it shuts down. On
your everyday system, don't.

**Setting a fee (read this for an old wallet).** Don't just accept a prefilled
number. The fee pays for the transaction's *size*, not the amount you're moving.
Old coins often sit in several pieces, so the sweep is larger and the fee higher
than you'd expect. Electrum's estimate on the online machine follows the live
network; use it as your anchor, and check the going sat/vByte rate at
[mempool.space](https://mempool.space). If you're not in a hurry, a low-priority
rate is cheaper and the coins still arrive. Turn on **Replace-By-Fee (RBF)** if
offered, so a too-low fee can be bumped rather than stuck. Before you sign, read
the **total fee in BTC and in your own currency** on the offline machine; it
should be a few units of currency, not a big slice of the balance. A fee set too low only waits (or you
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
