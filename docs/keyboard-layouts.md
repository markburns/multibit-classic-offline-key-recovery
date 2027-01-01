# A password typed on another keyboard layout

Part of the [MultiBit `.key` password recovery](../README.md) docs.

A computer turns key presses into characters by its keyboard setting. What is
printed on the keys plays no part. If the computer was set to one layout while
you pressed the keys of another, MultiBit stored different characters from the
ones you remember, and a search for the password as you remember it misses.

The tool has a pass for this. It takes the chunks you remember, works out which
keys type them on one keyboard, and tries what the same keys type on another.

## When it happens

- A laptop or a keyboard bought in another country.
- A fresh install, a second user account or a remote desktop that was still on
  US English when you set the password.
- A second language you switch to with a shortcut, left switched on.
- A Mac keyboard on a PC, or a PC then and a Mac now. The UK layouts of the two
  have `"` and `@` in each other's places.
- US International, the usual setting in the Netherlands and Brazil. On it the
  keys `'` `"` `` ` `` `~` `^` type nothing until the next key, then put an
  accent on it.

## What it does to a password

| The keys you pressed type this | On a keyboard for | The computer was set to | It received    |
|--------------------------------|-------------------|-------------------------|----------------|
| `crazy`                        | US English        | German                  | `crayz`        |
| `Zebra2013!`                   | German            | US English              | `Yebra2013!`   |
| `p@ss`                         | US English        | UK English              | `p"ss`         |
| `me@home`                      | UK English (Mac)  | UK English              | `me"home`      |
| `qwerty2013`                   | US English        | French                  | `azertyéà&"`   |
| `password`                     | US English        | Russian                 | `зфыыцщкв`     |
| `пароль`                       | Russian           | US English              | `gfhjkm`       |
| `caf'e`                        | US English        | US International        | `café`         |
| `m"unchen`                     | US English        | US International        | `münchen`      |

The French row shows why a year on the end needs care: the French number row
types `&é"'(-è_çà` until Shift is held.

Many of these land outside plain ASCII, where MultiBit's
[non-Latin bug](non-latin-passwords.md) applies as well: it stored one byte for
each character. The pass gives hashcat those bytes.

## What the tool asks

At the start it asks whether the computer could have been set to another
keyboard. A yes, or a "not sure", brings three more questions.

1. Which system MultiBit ran on: Windows, Mac, Linux or not sure. This limits
   which layouts the computer could have been set to, and settles what a dead
   key does before a letter it cannot accent.
2. Which countries or languages the keyboards could have been from. Pick from
   the list by number or name, as many as apply: the keyboard you set the
   password on, the one you have typed it on since, and what either computer
   was set up for. Enter on its own takes every layout the tool knows.
3. Which of the pairs it proposes to leave out, if any.

From the Netherlands on Windows it proposes:

```
   1  US International and US English
        the keys for café type caf'e
   2  US International and Dutch
        the keys for Qwerty2@ type Qwerty2"
   3  US English and Dutch
        the keys for Qwerty2@ type Qwerty2"
```

Each pair is tried both ways round: the keys of the first with the computer set
to the second, and the keys of the second with the computer set to the first.
US English is always in the list, since a computer is set to it until someone
changes that.

## What the pass tries

It runs after the first batches when you picked keyboards at the start, and any
time from the home screen (choice 7). For every form of your chunks, in the
capitals and with the endings the other batches use, it tries:

- the chunk as each mix-up types it
- that, then up to four keys of the number row
- that, then one or two symbol keys
- two chunks together
- a chunk and one of the 10,000 common words, in either order, both retyped

The number row and the symbol keys are tried as what those keys type under the
mix-ups you picked, along with the digits and symbols themselves.

If none of that matches it offers all 32 layouts, each against every other.
With that many mix-ups the common words are left out, because retyping each of
them for every mix-up would make millions of lines before hashcat started.

## When it finds the password

The password screen shows the bytes that open the wallet, which is the line to
write down. Under it the tool says which keyboard the keys were pressed for,
which layout the computer was set to, and what those keys type on your keyboard,
so you can see that the password you remembered was the right one.

## What it leaves out

- It retypes your chunks and the common words. A part of the password you have
  not given as a chunk stays as it is, and the long password list is not
  retyped. Give the parts you remember as chunks.
- The search on its own (choice 1) does not use the retyped chunks.
- Caps Lock, and input methods for Chinese, Japanese and Korean.
- The extra key of the Brazilian ABNT2 keyboard, which carries `/` and `?`.
- A character typed with AltGr, or Option on a Mac, is followed only where it
  is printed on the key. Where the tool has no Mac layout for a language it
  uses the PC one on a Mac too. The letters and the Shift level match, and the
  Option level may not.

What a dead key does before a letter it cannot accent is written from how
Windows, macOS and Linux are documented to behave, and has not been checked on
a running copy of each. Answering "not sure" to the system question tries every
reading.

## The layouts

US English, US International, UK English, UK English (Mac), German, German
(Mac), Swiss German, Swiss French, Swiss German (Mac), French (AZERTY), French
(Mac), Belgian (AZERTY), Dutch, Spanish, Spanish (Latin America), Italian,
Italian (older Mac, QZERTY), Portuguese, Brazilian (ABNT2), Swedish and
Finnish, Norwegian, Danish, Czech (QWERTZ), Hungarian, Turkish (Q), Canadian
French, Russian, Ukrainian, Greek, Hebrew, Dvorak and Colemak.

Each is the common layout of its name. A rarer variant, such as Polish 214 or
Turkish F, is a different layout and is not here.

## Where the tables come from

The plain and Shift levels of each layout in
[`keyboard_layouts.py`](../keyboard_layouts.py) were read from
[xkeyboard-config](https://gitlab.freedesktop.org/xkeyboard-config/xkeyboard-config)
2.46, the layout data Linux uses, and each table was compared with it key by
key. Three keys follow Windows where the two differ, and the file says which.
The AltGr level is written by hand from the Windows and Mac layouts and agrees
with xkeyboard-config wherever it has the same key.

[`test_keyboard_layouts.py`](../test_keyboard_layouts.py) holds the facts the
tables are tested against, each one checkable against a picture of the keyboard.
