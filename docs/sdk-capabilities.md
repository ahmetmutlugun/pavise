# SDK capability lockfile: feasibility (2026-12-21)

Idea: `pavise.lock` records what each SDK in an app can do (contacts, motion, `dlsym`, hosts…).
CI fails when an update changes it. Google's Capslock does this for Go; a few searches found
no iOS equivalent. Prototype: `prototypes/sdk-capabilities/` (Python, needs Xcode tools).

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
- Limits: hand-made ObjC test apps, arm64, not yet a real Xcode project or Swift app code.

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

## Next steps

1. Rust: capability table in `rules/capabilities.yaml`, `src/binary/capabilities.rs`, chained
   fixups (goblin 0.8 doesn't parse their imports; the prototype uses `dyld_info`).
2. `--link-map FILE`; without one, report embedded frameworks separately and the main binary whole.
3. `pavise lock`, `pavise lock --check`, `--accept <SDK>`; Action comment on the pull request.
4. Test on a real Xcode project with SwiftPM and CocoaPods SDKs in `pavise-testapps`.
5. Public SDK history, after the licence check.
