# Finding the password on a separate machine

Part of the [MultiBit `.key` password recovery](../README.md) docs.

The guessing can run on a different computer from the one that holds your wallet.
That keeps your `.key` and your private key on a machine you trust, while a faster
or spare machine does the grinding.

This works because `hash.txt` carries **no key and no password**. It's only the
salt and a scrambled chunk of the wallet, exactly what hashcat needs to test
guesses and nothing more.

1. **On your own machine,** run the helper up to Step 1 to create `hash.txt`
   (and Step 3, if you like, for `frags.txt`). Your `.key` never leaves here.
2. **Copy `hash.txt`** across to the search machine, plus `frags.txt` and
   `rockyou.txt` if you made them. Do **not** copy your `.key`.
3. **Search there.** Run the helper on that machine; it sees the existing
   `hash.txt` and reuses it, so it never asks for a `.key`. Or run hashcat
   directly (see [Running hashcat by hand](hashcat-by-hand.md)).
4. **Bring the password back on paper** to your own machine, where the `.key`
   lives, and do the sweep there.

One caveat to be clear about: `hash.txt` is **not** safe to make public. Anyone
who cracks it learns your password, and your password plus a copy of your `.key`
is your coins. So treat the hash as sensitive, keep it off shared or untrusted
machines, and don't post it anywhere. Splitting the work means no single machine
ever holds both your wallet file and the recovered password.
