# Finding the password on a separate machine

Part of the [MultiBit `.key` password recovery](../README.md) docs.

The guessing can run on a different computer from the one that holds your wallet.
That keeps your `.key` file on a machine you trust, while a faster or spare
machine does the grinding.

The search machine needs only `hash.txt`: the salt and the first 32 bytes of the
encrypted wallet, which is what hashcat tests guesses against. It holds no
password.

It is not harmless, and the machine you search on has to be one you trust. Once
the password is known, those 32 bytes decrypt to the first 32 characters of your
first private key, about two thirds of it. If that key's address has ever sent
coins, its public key is on the blockchain, and the missing third can then be
computed on ordinary hardware. So a machine that holds `hash.txt` and finds the
password holds most of your first key, and possibly all of it. Use a machine you
own, not a rented or shared one, and keep it offline while it searches.

1. **On your own machine,** run the helper up to Step 1 to create `hash.txt`
   (and Step 3, if you like, for `frags.txt`). Your `.key` never leaves here.
2. **Copy `hash.txt`** across to the search machine, plus `frags.txt` and
   `rockyou.txt` if you made them. Do **not** copy your `.key`.
3. **Search there, offline.** Run the helper on that machine; it sees the
   existing `hash.txt` and reuses it, so it never asks for a `.key`. Or run
   hashcat directly (see [Running hashcat by hand](hashcat-by-hand.md)).
4. **Bring the password back on paper** to your own machine, where the `.key`
   lives, and do the sweep there.
5. **Keep the search machine offline until the coins have moved,** then wipe its
   working folder. The folder holds `hash.txt` and a record of which search
   found the password.

`hash.txt` is **not** safe to make public or to hand to a cracking service.
Anyone who cracks it learns your password, and with it most of your first key.
Your password plus a copy of your `.key` is all your coins. Splitting the work
keeps the `.key` file, and every key after the first, off the search machine. It
does not keep the first key off it.
