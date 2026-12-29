# How it compares to btcrecover

Part of the [MultiBit `.key` password recovery](../README.md) docs.

[btcrecover](https://github.com/3rdIteration/btcrecover) is the other well-known
open-source wallet-password recovery tool. It's broader than this: it supports
many wallet formats and has richer guess-generation (token lists, typo rules). If
you need those, use it.

For this one job, a MultiBit Classic `.key`, a dedicated hashcat run is much
faster, because hashcat has a purpose-built, **GPU-accelerated** kernel for this
exact format (mode 22500). btcrecover's
[documented GPU support](https://btcrecover.readthedocs.io/en/latest/GPU_Acceleration/)
is for Bitcoin Core, Electrum, BIP39 and Blockchain.com, not MultiBit Classic, so
it runs this format on the **CPU**. (Some forks may add an OpenCL kernel, so check
your version.)

## Measured on an Apple M4 Pro

Both tools do the same MultiBit Classic work per guess: OpenSSL's `EVP_BytesToKey`
derivation (MD5 chained three times over password+salt to fill the 48 bytes of
AES-256 key and IV, with no extra stretching rounds) then one AES-CBC block to
check. (btcrecover prints this as "3 MD5 iterations"; that's the count of MD5
blocks, not KDF rounds. It's a weak, fast KDF, which is why these rates are so
high.) So the two numbers compare directly:

| Tool | How it ran this format | Guesses / sec |
|------------|-----------------------------------------|--------------:|
| hashcat    | GPU / Metal - `hashcat -b -m 22500`     |    ~437 M |
| hashcat    | GPU / Metal - sustained on a real mask  |    ~326 M |
| btcrecover | CPU, 12 threads - `--performance`       |     ~1.7 M |

That's roughly **200× faster** on this machine. The gap is really GPU vs CPU:
hashcat puts the whole guess on the graphics card, btcrecover (for this format)
does not. On a dedicated CUDA card hashcat is faster again, into the billions per
second. Your own numbers will differ with your hardware; reproduce them with the
two commands above against any MultiBit Classic `.key`.

So this tool is a focused wrapper that points hashcat's fast path at one wallet
type and walks you through it. For other wallet formats, or for its richer
token/typo guess rules, btcrecover is the more capable tool.
