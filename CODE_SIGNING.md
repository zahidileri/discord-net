# Code signing policy

Discord Net's own Windows executables are unsigned. The project has not been accepted into the SignPath Foundation program. No signing credentials are configured.

## Responsibilities

- Author and committer — [@zahidileri](https://github.com/zahidileri) maintains the source and build scripts.
- Reviewer — [@zahidileri](https://github.com/zahidileri) reviews contributions from outside the maintainer team before merging.
- Release and signing approver — [@zahidileri](https://github.com/zahidileri) reviews the source revision, build results and artifacts before approving a release.

These roles currently belong to one person. All team members must use multi-factor authentication for GitHub and SignPath access before signing is enabled.

## Release process

1. Build from a reviewed version tag using the [release workflow](.github/workflows/release.yml). Check the tag, commit, tests, dependency changes and build logs.
2. Limit signing to `Discord Net.exe` and `target/release/discord-net.exe` built from this repository. Require product name `Discord Net` and matching workspace versions. Never submit the upstream WinDivert DLL or driver for signing.
3. If signing is enabled, require manual approval of each signing request and verify both Authenticode signatures before packaging. Generate the checksum from the final ZIP. A checksum by itself cannot authenticate a publisher.
4. Test the downloaded draft, review any security detections and publish only after approval. Identify the signing status in the release notes.

If accepted, the intended attribution for signed releases is “Free code signing provided by [SignPath.io](https://about.signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).”

[Privacy policy](PRIVACY.md) · [Report a security issue](SECURITY.md) · [Foundation terms](https://signpath.org/terms)
