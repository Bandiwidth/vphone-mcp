import SwiftUI
import WebKit

@main
struct NavigationFixtureApp: App {
    var body: some Scene {
        WindowGroup { FixtureTabs() }
    }
}

private struct FixtureTabs: View {
    @AppStorage("fixture.note") private var savedNote = ""

    var body: some View {
        TabView {
            NavigationStack {
                List {
                    NavigationLink("Edit note") { NoteEditor(savedNote: $savedNote) }
                        .accessibilityIdentifier("fixture.note.open")
                    Section("Stored value") {
                        Text(savedNote.isEmpty ? "No saved note" : savedNote)
                            .accessibilityIdentifier("fixture.note.saved")
                    }
                    NavigationLink("Open local web page") { FixtureWebPage() }
                    NavigationLink("Open sample list") { FixtureList() }
                }
                .navigationTitle("VPhone Fixture")
            }
            .tabItem { Label("Browse", systemImage: "list.bullet") }

            NavigationStack { FixtureOptions() }
                .tabItem { Label("Options", systemImage: "gearshape") }
        }
    }
}

private struct NoteEditor: View {
    @Binding var savedNote: String
    @State private var draft = ""
    @State private var saved = false

    var body: some View {
        Form {
            TextField("Note text", text: $draft)
                .accessibilityIdentifier("fixture.note.text")
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            Button("Save note") {
                savedNote = draft
                saved = true
            }
            .accessibilityIdentifier("fixture.note.save")
            if saved {
                Text("Saved note").accessibilityIdentifier("fixture.note.confirmation")
            }
        }
        .navigationTitle("Note editor")
        .onAppear { draft = savedNote }
    }
}

private struct FixtureList: View {
    var body: some View {
        List(1...40, id: \.self) { number in
            NavigationLink("Item \(number)") {
                Text("Detail \(number)")
                    .navigationTitle("Detail \(number)")
            }
            .accessibilityIdentifier("fixture.item.\(number)")
        }
        .navigationTitle("Sample list")
    }
}

private struct FixtureOptions: View {
    @State private var showingHelp = false

    var body: some View {
        List {
            Button("Show help") { showingHelp = true }
                .accessibilityIdentifier("fixture.help.open")
        }
        .navigationTitle("Fixture options")
        .sheet(isPresented: $showingHelp) {
            VStack(spacing: 20) {
                Text("Fixture help").font(.headline)
                Button("Dismiss help") { showingHelp = false }
                    .accessibilityIdentifier("fixture.help.dismiss")
            }
            .padding()
        }
    }
}

private struct FixtureWebPage: UIViewRepresentable {
    func makeUIView(context: Context) -> WKWebView {
        let view = WKWebView(frame: .zero)
        view.loadHTMLString(
            """
            <!doctype html><html lang="en"><head><meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Local fixture page</title></head><body>
            <h1>Local fixture page</h1><p>This page is bundled with the fixture.</p>
            </body></html>
            """,
            baseURL: nil
        )
        return view
    }

    func updateUIView(_ uiView: WKWebView, context: Context) {}
}
