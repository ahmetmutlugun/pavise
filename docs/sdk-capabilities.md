# SDK capability lockfile (2026-12-21)

`pavise.lock` records what each SDK in an app can do (contacts, motion, loading code by name…).
CI fails when an update changes it. Google's Capslock does this for Go; a few searches found
no iOS equivalent. Original prototype: `prototypes/sdk-capabilities/` (Python, needs Xcode tools).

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
  their callers instead. Extension methods (`$sSo…C5AdKitE…`) are not shared.
- Swift type descriptors (`…Mn`) are ignored: metadata mentions a type without using it.
- References with no known module are listed as `(unattributed)`, never dropped.

Checked with the release binary: six stripped apps with real SDKs match each SDK's own archive
exactly (195 capabilities, none missed or extra). A Swift app built by Xcode (two Swift packages, a
share extension, a vendor SDK) matches its source. All 33 corpus apps run, median 0.28 s.

## Not covered yet

1. GitHub Action input and pull request comment.
2. Hosts per SDK (the prototype showed they change more often, so report, don't fail).
3. CocoaPods projects, link-time optimisation (`lto.o` hides modules), arm64e on a real app.
4. Consistent names: an extension is `Share` with a link map and `Share.appex` without.
5. Public SDK history, after the licence check.
