# Release checklist

The [quick start](README.md#quick-start) points to a specific GitHub tag. Anyone can download the installer without a GitHub account.

## Verify the download

Download both assets from the [release](https://github.com/jcastro/unifi-app-store/releases/tag/v1.7.12) into the same folder. On macOS run

```sh
shasum -a 256 -c UniFi-App-Store-1.7.12.zip.sha256
```

On Linux use `sha256sum -c UniFi-App-Store-1.7.12.zip.sha256`. Compare the digest with the release notes before extracting. A checksum detects damaged files. Trust in the source still depends on GitHub and the publisher.

## Publish from a clean checkout

1. Update the version in the manager, launcher, command generator and guides. Add a dated English entry to the [changelog](https://github.com/jcastro/unifi-app-store/blob/main/CHANGELOG.md).
2. Commit the changes and run `bash ci/check-mac.sh` on your Mac. It prints the exact commit it tests. Complete the [package checks](TESTING.md#local-checks), push that commit to main and push its matching version tag.
3. GitHub Actions runs the Linux and package checks on the tag and publishes a stable release with the ZIP, checksum and changelog notes. Gateways with automatic manager updates enabled can now install it.
4. Check the publishing job and the [public download](https://github.com/jcastro/unifi-app-store/releases/latest). Rerunning the job verifies the existing release without replacing it.

Keep temporary signed URLs from `command.py` or `Copy-Command.command` private.

## Test a separate installer

Run `python3 -IB tools/build_package.py --beta 1` for a standalone wizard and checksum in `dist-beta/`. The number identifies the iteration. The ZIP contains its own wizard, catalog and setup code. Test it in the restricted preview on a supported gateway. Only sample configuration runs in this session. Live services and migrations need separate validation.

Reserve `store-vX.Y.Z-beta.N` for a GitHub pre-release with both assets. Keep `netbird-vX.Y.Z-beta.N` for the network client. Never retag either artifact as stable. The stable updater requires a numeric `vX.Y.Z` release with a stable ZIP and rejects drafts and pre-releases.
