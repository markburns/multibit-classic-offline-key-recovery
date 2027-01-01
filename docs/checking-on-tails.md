# Checking the tool on real Tails

Part of the [MultiBit `.key` password recovery](../README.md) docs. This page is
for whoever maintains the tool, not for someone recovering a wallet.

Three parts of the tool have only ever run in tests, or on a Mac:

- the offline check on Tails, where a firewall hides the network from the
  connection test and the tool has to read the routing table instead;
- the hidden password prompt and the screen wipe, in the terminal Tails ships;
- the steps the tool prints for Electrum, which were written from Electrum's
  documentation and never clicked through.

One sitting with a Tails stick settles all three. The steps below were written
from the code and from the Tails and Electrum documentation, and nobody has run
them yet. Where a menu or a message differs from what is written here, that
difference is a result: write it down.

No real wallet is used. Parts 1 to 3 need no money. Part 4 moves a small amount
of real bitcoin and pays two transaction fees.

## What to bring

| Thing                      | Notes                                                         |
|----------------------------|---------------------------------------------------------------|
| A computer Tails starts on | A PC, or an older Intel Mac. Not a Mac with an Apple chip.    |
| A Tails USB stick          | The current release, made and verified as Tails describes.    |
| A second USB stick         | For the forged wallets, and later the transaction files.      |
| A device that stays online | With Electrum on it. Another computer, or this one restarted. |
| Two forged wallets         | Made below. They hold a public test key.                      |

[tails.net](https://tails.net/) has the download and the steps to verify it.

Make the forged wallets on any machine that has this repository, from its top
folder, and copy both to the second stick:

```
python3 -m demo.forge_wallet demo-wallet.key hunter2
python3 -m demo.forge_wallet odd.key "$(printf 'hunter\a2')"
```

Both hold the private key for the number 1,
`KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn`, whose address is
`1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH`. Anything sent there is taken within
seconds, so it controls nothing. The second wallet's password has a byte no
keyboard types (a bell character) between `hunter` and `2`.

## Part 1. The offline check

Start Tails normally, connected to a network. Download this tool in Tor Browser
(the newest release's "Source code (zip)" on the repository's releases page),
extract it, and copy the two forged wallets into its folder. Open a terminal
in that folder.

| #   | Do                                           | Should happen                                        |
|-----|----------------------------------------------|------------------------------------------------------|
| 1.1 | `python3 --version`                          | 3.9 or later. Note it.                               |
| 1.2 | `sh run.sh --reveal` with Tails still online | A red warning: `This machine is still on a network.` |
| 1.3 | Wi-Fi off, any cable out, press Enter        | No warning. `Path to your .key file:` appears.       |
| 1.4 | Optional: restart in Offline Mode, redo 1.2  | Straight to the path prompt.                         |

Offline Mode is on the Welcome Screen, under Additional Settings.

Step 1.2 is the reason for this page. Tails lets nothing out except through
Tor, so the tool's connection test fails on a Tails that is online, exactly as
it does on one that is offline. `_route_off_this_machine` in `recover_core.py`
asks the system for a route instead, and has only been tested against a
stand-in. If 1.2 goes to the path prompt with no warning, the tool would reveal
a key on an online Tails without a word.

## Part 2. The reveal

Carry on from 1.3, offline.

| #   | Do                                                  | Should happen                                        |
|-----|-----------------------------------------------------|------------------------------------------------------|
| 2.1 | Drag `demo-wallet.key` from Files into the terminal | Its path is typed for you.                           |
| 2.2 | Answer the five privacy questions with `y`          | They are asked one at a time.                        |
| 2.3 | At `The password:` type `wrong`                     | Nothing shows as you type. Then `Couldn't decrypt.`  |
| 2.4 | Run it again and type `hunter2`                     | Nothing shows as you type. Then the key above.       |
| 2.5 | On another run, paste a word at that prompt         | The pasted text does not show.                       |
| 2.6 | After Part 3, press Enter up to the wipe            | The screen clears. The key is not in the scrollback. |
| 2.7 | Run it with `odd.key` and type `hunter\x072`        | The same key is shown.                               |
| 2.8 | Quit, then `ls -A` in the tool's folder             | Nothing new: no `tmp`, no `__pycache__`.             |

In 2.6 the wipe is the prompt that ends `Press Enter to wipe it off this
screen`. Scroll up afterwards with the mouse wheel or Shift+PageUp. If the key
is still there, note which terminal Tails opened. The tool clears the screen
and then empties the scrollback, in that order because GNOME's terminals clear
a screen by moving it into the scrollback. That order was checked in tmux and
has not been tried on a GNOME terminal, so this step is the first real test of
it.

In 2.7, `\x07` is typed as four characters. It is how the hand-off screen
writes a byte that cannot be typed, or a space at either end of the password,
and how the reveal reads one back.

## Part 3. Electrum on Tails, offline

The tool is waiting at `At the box that takes the keys? Press Enter.`

| #   | Do                                          | Should happen                                              |
|-----|---------------------------------------------|------------------------------------------------------------|
| 3.1 | `Apps ▸ Internet ▸ Electrum Bitcoin Wallet` | Electrum opens. Note any dialog Tails shows first.         |
| 3.2 | Start a new wallet                          | A choice reads `Import Bitcoin addresses or private keys`. |
| 3.3 | Paste the key and finish                    | Electrum asks for a password for the wallet file.          |
| 3.4 | `View ▸ Show Addresses`                     | `1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH`                       |
| 3.5 | Open the `Tools` menu                       | `Load transaction ▸ From file` is there.                   |
| 3.6 | `File ▸ Delete`                             | The wallet's file is gone from `~/.electrum/wallets/`.     |
| 3.7 | Restart Tails and open Electrum             | No wallet from before.                                     |

Note Electrum's version too (`Help ▸ About`). Step 3.7 is what the note under
step 2 of the tool's signing steps describes: Tails forgets the wallet.

## Part 4. The round trip, with a little real bitcoin

Parts 1 to 3 cannot check the signing steps, because the test key's address
holds nothing to spend. This part follows the tool's steps 1 to 7 and the
broadcast with a key that does hold something. It does not use the tool.

It needs an old-style key (an address starting with `1`, like every MultiBit
Classic key) holding a small amount. One way to make one, not yet tried: on the
offline Tails, create a throwaway standard wallet in Electrum, open the Console
tab (`View ▸ Show Console`) and run `getprivatekeys(getunusedaddress())`. It
prints something like `p2wpkh:K…`. The part after the colon, imported on its
own as in 3.2, is treated as an old-style key. Write that key on paper for the
length of this test, since Tails forgets the wallet at shutdown.

| #   | Where   | Do                                             | Should happen                                      |
|-----|---------|------------------------------------------------|----------------------------------------------------|
| 4.1 | Offline | Import the key as in 3.2                       | An address starting with `1`.                      |
| 4.2 | Online  | New wallet, same choice, paste the address     | The title bar says watching-only.                  |
| 4.3 | Online  | Send a small amount to that address            | The wallet shows the balance.                      |
| 4.4 | Online  | Pay the whole balance to yourself; preview it  | The unsigned transaction can be saved as a file.   |
| 4.5 | Offline | `Tools ▸ Load transaction ▸ From file`         | Destination in full, fee as an amount, no warning. |
| 4.6 | Both    | The same again, carried as a QR code or text   | Offline, the fee is missing or cannot be checked.  |
| 4.7 | Offline | Sign the one from 4.5 and save it to the stick | Its status changes to signed.                      |
| 4.8 | Online  | Load the signed file and press Broadcast       | Accepted, and it appears in History.               |
| 4.9 | Offline | `File ▸ Delete`                                | As 3.6.                                            |

In 4.4, note what the button that saves the file is really called. The guide
says it is under *Export* in older versions and *Share* in newer ones.

With one computer, Tails shuts down between 4.1 and 4.5 and again before 4.8.
Import the key again each time you come back to it. That is the path the note
in the signing steps describes, and it is worth doing this way once.

Step 4.6 tests one sentence: "A QR code leaves out what this machine needs to
check the fee." If the fee shows up correctly from a QR code, that reason is
wrong for that version of Electrum and the sentence should go.

## What to write down

For each numbered step: what happened, and the exact words on screen wherever
they differ from this page. Add the Tails version, the Python version from 1.1
and the Electrum version from 3.1. A step that cannot be done as written is a
result too.

Where a difference would be fixed:

| Result                            | Where                                                           |
|-----------------------------------|-----------------------------------------------------------------|
| 1.2 or 1.3 goes wrong             | `network_reachable`, `_route_off_this_machine` (core)           |
| Typing shows in 2.3 to 2.5        | `ask_secret` (ui)                                               |
| The key stays in the scrollback   | `clear_screen`, `_SecretOnScreen` (ui)                          |
| 2.7 does not open the wallet      | `bytes_from_shown`, `decrypt_best` (core)                       |
| A menu or button has another name | `import_walkthrough`, `sign_walkthrough`, `broadcast_step` (ui) |
| 4.6 shows the fee from a QR code  | `sign_walkthrough` (ui)                                         |

"core" is `recover_core.py` and "ui" is `recover_ui.py`. Wording that changes
there changes in [Moving your coins](moving-your-coins.md) and
[Running on an offline computer](offline.md) as well.
