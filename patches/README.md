# BPS patches

Apply the patch that matches your own, legally dumped ROM (untrimmed `.nds`)
with any BPS patcher, for example [Flips](https://github.com/Alcaro/Flips) or
Rom Patcher JS. Patchers check the source checksum, so a wrong dump is
refused.

| Game | Patch | Clean ROM SHA-1 | Patched ROM SHA-1 |
| --- | --- | --- | --- |
| Mario Kart DS (USA) | `AMCE.bps` | `691e00d9a5dd80b04f80cc7559503e8b06848785` | `c045d16f3655896667bdd3aa2b42854ff7c3ad53` |

These are delta patches: game content is expressed as copies from your ROM,
and the bytes they carry are the kart-wpa ARM7 code and header fields.
`patch/check_bps.py PATCH ROM` re-checks that and the checksums.

To rebuild them from source (needs `arm-none-eabi-gcc`; the BPS writer is
built in):

```sh
python3 patch/build.py game.nds --bps-out patches/<id>.bps
```

The patched ROM SHA-1 above was produced with GCC 13.2.1
(`arm-none-eabi-gcc` from Ubuntu 24.04); another compiler version builds a
working patch with a different checksum.

See the main [README](../README.md) for how to run the patched game.
