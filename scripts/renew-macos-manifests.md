# Renew the approved macOS release on the offline signer

Use a dedicated offline account and a reliable UTC clock. Keep signing keys,
the private spool and this job off the Milvago server. This job only extends
a previously qualified, signed, unexpired set. It cannot qualify Apple
signatures, notarization, binaries or the contents of a new release.

## Approve one version

1. Use a private, canonical absolute directory `$SPOOL` for this edition and
   version. Create it and `$SPOOL/initial` with mode 0700. Put the final
   `milvago-community-<version>-macos.pkg` and only the five signed JSON
   envelopes below in `initial`. Replace `<version>` with the qualified version.
   Use independent regular files owned by the signer, mode 0600.

   - `community-macos-<version>-source.json`
   - `community-macos-current-source.json`, an identical copy
   - `community-macos-update.json`, without authorized rollbacks
   - `community-macos-<version>-runtime-aarch64-apple-darwin.json`
   - `community-macos-<version>-runtime-x86_64-apple-darwin.json`

   In hybrid mode add a matching `.v2.json` companion in place of each
   `.json` suffix, retaining the original files. Use compact JSON with UTC
   deadlines in whole seconds. A single final LF is accepted on classic envelopes.
   For a new spool only, create `$SPOOL/active` containing `initial` (0600).
2. Load `MILVAGO_UPDATE_PUBLIC_KEY` and `MILVAGO_PUBLISHER_V2` from the
   independent release configuration. Set `VERSION` to the approved version.
   Use Node.js with SLH-DSA-SHA2-256s and raw public key support (tested on 26.15).

   ```sh
   node scripts/renew-macos-manifests.mjs status "$SPOOL" "$VERSION" hybrid
   ```

3. Compare the package SHA-256, version, edition, public pins and signed
   contents with the independent qualification records. Only after review,
   write the reported `approval_sha384` as the sole line of `$SPOOL/approval`
   (0600). Never populate it automatically. It binds the profile, public keys
   and all four distinct payloads except their top-level `expires_at`.
   Use a new spool and approval for a different version, package or key set.

## Schedule and deliver

Use the offline key manager to supply inherited descriptors 3 (update Ed25519),
4 (publisher Ed25519) and 5 (publisher SLH-DSA-SHA2-256s) as PKCS#8 DER.
Run daily with the same public environment and account.

```sh
node scripts/renew-macos-manifests.mjs renew "$SPOOL" "$VERSION" hybrid
```

For an explicitly classic distribution only, use `classic` for both commands,
unset `MILVAGO_PUBLISHER_V2` and supply descriptor 3 alone. Missing or extra
hybrid proofs cause rejection. A hybrid release always requires both signatures.

On macOS, adapt [the LaunchAgent template](renew-macos-manifests.plist) on
the signer. Set the working directory and both log paths, replace the three
public placeholders and review the command. The sample expects `./node`,
`./scripts/{renew-macos-manifests,signed-documents}.mjs`, `./spool` and a
separate protected key directory. Use an existing signer wrapper instead of
file redirection if keys are provided by a key manager. Never export keys to
set up the timer. Protect all parent directories, scripts and configuration
against modification by other accounts. Keep secrets out of the plist and logs.

Install the reviewed copy as `$HOME/Library/LaunchAgents/ai.milvago.community.manifest-renewal.plist`
with mode 0600 in the dedicated signer's session. Run `plutil -lint "$PLIST"`
then `launchctl bootstrap "gui/$(id -u)" "$PLIST"` with `PLIST` set to that
absolute path. This runs on load and daily at 09:00 local time while logged in.
Monitor successful executions and stderr, including alerts at 10, 5 and 1
days remaining. A missed run or a signing failure needs operator attention.

At ten days or less the job stages a complete generation. It extends
deadlines to 30 days from now, preserves longer authorizations byte for byte,
verifies the entire result and atomically replaces the local `active` pointer.
Use only the directory named by `active` after a successful run. Transfer that
complete public generation through the normal release process before the old
deadline. Check the approval again before distribution. The job neither
publishes to a server nor changes rollout or organization policy.

To withdraw approval, stop the job with `launchctl bootout "gui/$(id -u)" "$PLIST"`,
wait for it to exit and remove `approval`. Also pause the campaign and withdraw
the server files if required. Existing signatures keep their original validity.
Never edit active generations. After an interruption check that the signer
is idle before clearing a stale `.renew.lock`. Retain the active directory and
archive or remove older generations according to the release retention policy.
An expired or incomplete set requires a newly approved release signing cycle.

Run `node --test scripts/renew-macos-manifests.test.mjs` with temporary test keys.
