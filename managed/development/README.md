# Reproduce the offline Go image

Use this lab to test a preinstalled compiler in an isolated ARM64
Firecracker Cell. The standard launcher still accepts `ubuntu` and
`busybox`. Only the disposable test host can select the prepared disk.
Leave installed workers and their signed boot files untouched.

## Prepare the inputs

Use an unprivileged account with Python 3.9 or later and a local Docker
engine that runs Linux ARM64 containers. The tested setup uses Docker
Desktop on Apple silicon. Choose a private directory outside the checkout.
Allow 3 GiB of memory for Docker and several GiB of free disk space.

Cache these two regular files in one directory. Use the original
compressed archives, without any sector padding.

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| [ubuntu-base-24.04.5-base-arm64.tar.gz](https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/) | 29,936,675 | `a91d5a93010193712d346d761372b7c9db6dfcf093893161c64ca107f05914f2` |
| [go1.27.4.linux-arm64.tar.gz](https://go.dev/dl/go1.27.4.linux-arm64.tar.gz) | 67,129,258 | `3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92` |

Use the Ubuntu archive verified when preparing the ARM64 worker release.
For a fresh download, also obtain the matching `SHA256SUMS` and
`SHA256SUMS.gpg` from Ubuntu. On the machine with the trusted Ubuntu
archive keyring, run the signature check from
[ARM64 preparation](../prepare-arm64.sh) in the input directory.

```bash
(
  set -euo pipefail
  gpgv --keyring /usr/share/keyrings/ubuntu-archive-keyring.gpg \
    --status-fd=1 SHA256SUMS.gpg SHA256SUMS |
    grep -F 'VALIDSIG 843938DF228D22F7B3742BC0D94AA3F0EFE21092 '
  grep -Fx 'a91d5a93010193712d346d761372b7c9db6dfcf093893161c64ca107f05914f2 *ubuntu-base-24.04.5-base-arm64.tar.gz' SHA256SUMS |
    sha256sum -c -
)
```

Compare the Go file with the [published Go checksum](https://go.dev/dl/).
The recipe checks both byte counts and hashes before opening either archive.
If the publisher has rotated an input, use an already verified copy or
review a new recipe. A newer release requires new pins and a new boot test.

Cache the builder on the same local engine before going offline.
On Linux use the local `default` context in place of `desktop-linux`.

```bash
docker --context desktop-linux pull --platform linux/arm64 \
  python@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
```

## Build twice

From the root of `cells-runtime`, set `inputs` to the archive directory
and `image` to a new absolute path under an existing private directory.

```bash
(
  set -euo pipefail
  umask 077
  python3 -B managed/development/reproduce.py "${inputs:?}" "${image:?}"
)
```

Each build runs without a network, package installation or image pulls.
It gets read-only copies of just the recipe and inputs, an empty output
directory and temporary storage. The builder preserves archive order,
adds Go under `/usr/local/go` and links `go` and `gofmt` into
`/usr/local/bin`. It never runs a guest binary. Regular file contents
pass through numbered temporary files. Only the ext4 image receives
guest paths, links, ownership and modes. Archive times and extended
attributes are outside this recipe.

The builder sets fixed filesystem metadata, runs `e2fsck -fn` and
compresses a 1 GiB disk. Each build must match the pinned archive,
disk and manifest before comparison. A successful run leaves two files.

- `scratch.ext4.gz` is 110,406,908 bytes with SHA-256
  `04b9f0c1640cc4f31ac5969d2289e6fb2691addabad52648d18afc49542ffd06`.
- `manifest.json` records the inputs, builder digest, recipe hashes,
  intermediate archive, padded Ubuntu boot drive and scratch image.
  The trusted recipe supplies the expected disk digest independently.

Use the [Firecracker development test](https://github.com/bitop-cells/cells-web#verify-an-offline-development-image)
with the resulting `image` directory. The test checks the signed Ubuntu
drive separately. Prepopulating `/root` on fresh scratch avoids unpacking
the compiler during the ordinary guest boot deadline. The compressed disk
is a local fixture. Do not install it on a worker or publish it as a signed
runtime release.
