# SDK capability lockfile (2026-12-21)

`pavise.lock` records what each SDK in an app can do (contacts, motion, loading code by name…).
CI fails when an update changes it. Google's Capslock does this for Go; a few searches found
no iOS equivalent. The Python prototype in `prototypes/sdk-capabilities/` stays because it reads SDK
archives before they are linked, which `pavise lock` can't; the survey below was made with it.

**Verdict: viable.** Low noise, accurate attribution, real undocumented changes found.

## Are updates noisy? No

91 releases of 8 closed-source SDKs (AppLovin, BigoADS, FullStory, ironSource, Mintegral,
Smartlook, Unity Ads, Vungle), last patch of up to 12 recent minors each: 83 updates.

- 13 changed the capability set; 54 changed neither capabilities nor hosts.
- The rest only added hosts, so hosts should be reported but not fail CI by default.

## Can a capability be traced to an SDK linked into the main binary? Yes, with a link map

Vendor archives have no debug info, so the debug map (`callsites.rs`) shows only app code.
The linker's map (`LD_GENERATE_MAP_FILE=YES`) names the library for every function, and works
on a stripped binary because `strip` doesn't move code.

- Tuned on 4 apps, each linking Unity Ads, ironSource and BigoADS: every capability found in the
  SDK's own archive was traced to it, none to the wrong SDK, unchanged SDKs showed no diff.
- Holdout (Mintegral, Vungle, Smartlook; 2 apps): same result. Two apparent Vungle misses came
  from scoring against its dynamic build; the static one doesn't import those symbols.
- App code (Contacts, Calendar, Location) was credited to the app only.

## Pitfalls (each caused wrong results)

- Static archives built with recent Xcode hold selectors as `_objc_msgSend$name` undefined
  symbols, not strings.
- ADRP tracking must forget a register on any other write, after `BL`, and at function starts.
  A stale page in `x8` made `add x8, #imm` look like a class reference in the wrong SDK.
- Subclassing an Apple class leaves a pointer in `__objc_data`, not a code reference.
- Vendors switch between static and dynamic packaging, and some ship both. Compare like with like.

## What a finding can and can't say

It shows what code *can* do, not that it runs. Capabilities reached through `dlsym` or
obfuscated names are missed, so run-time lookup is itself a capability.

Real updates did add capabilities that their release notes don't mention. Before publishing any
such finding about a named SDK: test it at run time, contact the vendor, and check the SDK's licence.

## Implementation (`pavise lock`, 2026-12-21)

- `rules/capabilities.yaml`: API → capability. Bump its `version` on any change; lockfiles made
  with another version are refused instead of showing false changes.
- `src/binary/fixups.rs` (pointer slots, chained fixups), `src/binary/linkmap.rs` (address → module),
  `src/capability/` (`trace.rs` references, `lock.rs` file and diff), `src/lock_cmd.rs` (CLI).
- **Shared code:** the linker keeps one copy of Swift helpers such as `$sSo17CLLocationManagerCMa`
  and of folded functions, and the map names only the first library. What they use is credited to
  their callers instead. Extension methods (`$sSo…C5AdKitE…`) are not shared. Generic code compiled
  for one type (`…Tg5`, such as `Array<CLLocationManager>.append`) is shared too; before that was
  handled, the SDK linked first got the capability and an identical one after it got none.
- **Matching a link map** compares every section's address and size, then the file name.
- Swift type descriptors (`…Mn`) are ignored: metadata mentions a type without using it.
- References with no known module are listed as `(unattributed)`, never dropped.

Checked with the release binary: six stripped apps with real SDKs match each SDK's own archive
exactly (195 capabilities, none missed or extra). A Swift app built by Xcode (two Swift packages, a
share extension, a vendor SDK) matches its source. All 33 corpus apps run, median 0.28 s.
Small apps built with known contents also match (2026-12-23): CocoaPods as static libraries, static
frameworks and dynamic frameworks (Xcode), thin LTO and arm64e (clang).

**Full LTO** (`LLVM_LTO=YES`) moves code of source-built SDKs into other modules' functions, so it
can be listed under the app. If the app already has the same capability, the SDK gaining it doesn't
show. `pavise lock` prints a note; lock a build without LTO instead. Closed-source SDKs are normally
machine code, which LTO leaves alone.

## GitHub Action

```yaml
permissions: { contents: read, pull-requests: write }
steps:
  # …checkout, then xcodebuild with LD_GENERATE_MAP_FILE=YES and -derivedDataPath build
  - uses: ahmetmutlugun/pavise/.github/actions/pavise@<release>
    with:
      ipa-path: App.ipa
      lockfile: pavise.lock
      link-map: build/**/App-LinkMap-normal-arm64.txt  # one path or glob per line
      version: <release>
```

- The job fails when an SDK can do more, whatever `fail-on` says. The table is in the job summary,
  and one comment per lockfile is added to the pull request, then updated by later runs.
- No comment if nothing was ever added, with `comment: false`, or on pull requests from forks
  (read-only token: a warning instead). Never switch to `pull_request_target` to get around that.
- Pin `version`: a release with a new capability table needs a new lockfile first.
- `.github/actions/pavise/lock.sh` holds the logic; `tests/action_lock.rs` runs it against a local
  stand-in for GitHub's API. The published Action is only tested after a release (`action-smoke.yml`).

## Not covered yet

1. Hosts per SDK (the prototype showed they change more often, so report, don't fail).
2. CocoaPods, LTO and arm64e on a large real app (small ones are checked, see above).
3. Public SDK history, after the licence check.
