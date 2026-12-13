# MicroVM runtime

The host supervisor and the in-guest helper have different authority. Review effects on disk ownership, expiry and network isolation before changing either.

Keep `cells-core` beside this checkout. Use `./check fast` while iterating and `./check` before handoff.

Linux x86-64 and ARM64 build the managed provider. Test pure boundaries locally. Image preparation and KVM smoke scripts change hosts.
