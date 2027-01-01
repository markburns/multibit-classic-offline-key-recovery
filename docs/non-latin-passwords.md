# Non-Latin and accented passwords

Part of the [MultiBit `.key` password recovery](../README.md) docs.

If your password had Japanese, Arabic, Cyrillic, Greek, emoji, or even an
accented Latin letter like `é` or `ñ`, a normal search can miss it even when you
remember the password exactly. MultiBit Classic had a bug here, and this tool has
a pass that works around it.

## The bug

MultiBit passed your typed password to Spongy Castle's `PKCS5PasswordToBytes`,
which converts each character to a single byte with a plain Java `(byte)` cast:
it keeps the low byte and throws away the high byte. Pascal Bergeron documented
this in detail at
[pascal-bergeron.com](https://pascal-bergeron.com/en/posts/multibit-corrupt-password/).

So a character like `é` (U+00E9) was stored as the one byte `E9`, and the euro
sign `€` (U+20AC) was stored as `AC`. A cracker that feeds the normal UTF-8 form
of your password (`é` is `C3 A9`, `€` is `E2 82 AC`) hashes different bytes than
your wallet did, and never matches, even with the right password.

## What the tool does

Answer **yes** to the question at the start ("Did your password have any
non-Latin or accented characters?") and, when the quick batches miss, it runs a
MultiBit non-Latin pass. You can also run it any time from the home screen
(option 6).

It takes the parts you remember, re-encodes them the same mangled way MultiBit
did (keeping the low byte of each character), and tests those exact bytes with
hashcat. It tries the parts on their own, then with up to four trailing digits (a
year or PIN), then with one or two symbols.

Only this pass tries a chunk the way MultiBit stored it. The other batches and
the search on its own try an accented or non-Latin chunk as you typed it, and
those bytes cannot open a MultiBit wallet. A "no match" from them therefore
says nothing about such a chunk: a word from the list beside it, or a chunk on
each side of a word, has not been tried in MultiBit's form. The tool says so
when you give such a chunk, and the first run then makes this pass whatever you
answered at the start.

If it finds the password, it shows it to you the way you'd recognise it, and
handles the mangling for you when you reveal the private key and sweep. The
reveal uses the stripped bytes automatically on every system, Windows included.
A clean Linux or Tails machine is still the safer place for that step.

## What it needs from you

The tool can only re-encode text you can give it, so this pass needs you to type
or paste the non-Latin part you remember. If you don't remember any of it, there
is nothing to mangle and test.
