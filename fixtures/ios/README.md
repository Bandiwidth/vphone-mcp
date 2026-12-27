# Live navigation fixture

An iPhone app for verifying VPhone MCP navigation and text persistence. It targets iOS 16 and later. The project contains a notes editor, a 40-row list, a second tab with a modal, and a local WebKit page. The app saves one note in local preferences.

Open `NavigationFixture.xcodeproj` on a Mac with Xcode. For an iPhone build, use your test signing team and install the signed app on a configured guest using your existing IPA workflow. The configured bundle ID is `com.example.vphone.NavigationFixture`. If your signing team requires a different ID, use that ID in the MCP calls. The project source can be prepared on Windows, while the iPhone build and signing require the Mac toolchain.

## Acceptance route

Run `python scripts/verify_ios_navigation.py my-phone --probe-only` from the repository root before testing. On a clean installed fixture, `python scripts/verify_ios_navigation.py my-phone --fixture` checks text entry, save and relaunch. Supply the bundle ID after `--fixture` if you changed it when signing. Run the same acceptance on a Windows-backed phone and a macOS-backed phone with MCP changes enabled.

1. Launch the fixture and verify the `VPhone Fixture` title. Tap `Edit note` and verify `Note editor`.
2. Tap the `Note text` field. Take a fresh observation, then use `vphone_app_type` with field identifier `fixture.note.text` and a unique non-sensitive sample. On a clean fixture the expected full value is the sample itself.
3. Tap `Save note`, verify the `Saved note` confirmation, terminate the app, and relaunch it. Verify the same sample under `Stored value` using accessibility or the screenshot. Save the MCP session ID and the before and after evidence.
4. Open `Open sample list`. Scroll until the next expected item appears, open it, then go back. Open the Options tab, show and dismiss the help sheet. Check that the app remains in the foreground.
5. Open `Open local web page` and verify that `Local fixture page` appears. Return to the root.
6. Save and replay an approved route. Interrupt a step after the action is sent, then verify that resuming checks the destination without repeating the input. Compare runs and record the first unmatched checkpoint if a route changes.

Record the host, server version, guest version, fixture version and outcome. Inspect the session screenshots before sharing them.
