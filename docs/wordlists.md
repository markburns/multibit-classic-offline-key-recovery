# Choosing a wordlist

Part of the [MultiBit `.key` password recovery](../README.md) docs.

The default is **rockyou**: 14 million real passwords leaked in 2009. For a
wallet from the early 2010s it's a strong single starting list, which is why the
wizard uses it.

If rockyou plus your fragments don't land it, add more fragments before you reach
for a bigger list. A chunk you recall turns billions of guesses into thousands.
Try other lists only once you've added everything you can.

Other public lists worth trying, roughly largest-impact first:

| List | Why | Where |
|-------------|------------------------------------------------|----------------------------------|
| SecLists    | a big curated collection of real-world lists   | github.com/danielmiessler/SecLists |
| Weakpass    | very large aggregated cracking lists           | weakpass.com                     |
| CrackStation| a broad general-purpose dictionary             | crackstation.net                 |

A list in your own language, or from your own era and habits, often beats a
bigger generic one. Only download wordlists from sources you trust: hashcat
reads every line of one, and a bug in reading its input files was fixed as
recently as version 8
([How to trust this](trust.md#hashcat-is-the-part-you-have-to-check-yourself)).
Point hashcat at any list you have:

```
sh run.sh --run -- -a 0 /path/to/list.txt -r rules/mutations.rule
```

Bigger lists take proportionally longer. On this M4 Pro (~300 M guesses/sec),
rockyou with a rules file is minutes; a billion-line list is hours.
