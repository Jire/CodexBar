#if os(Linux)
import Foundation
#if canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#endif
import Testing
@testable import CodexBarCore

struct AntigravityDesktopAuthLinuxTests {
    private static let linuxDesktopPath = "/opt/Antigravity/resources/bin/language_server"
    private static let linuxDesktopCommand =
        "/opt/Antigravity/resources/bin/language_server " +
        "--standalone --override_ide_name antigravity --subclient_type hub " +
        "--https_server_port 0 --app_data_dir antigravity"

    @Test
    func `reads desktop csrf token from proc environ for same user app`() throws {
        let fixture = try Fixture(
            pid: 4242,
            exeTarget: Self.linuxDesktopPath,
            environ: "OTHER=1\0ANTIGRAVITY_SERVER_CSRF_TOKEN=synthetic-linux-csrf\0")
        defer { fixture.remove() }

        let entry = AntigravityStatusProbe.ProcessEntry(
            pid: 4242,
            command: Self.linuxDesktopCommand)
        let token = AntigravityStatusProbe.desktopCSRFToken(
            for: entry,
            procRoot: fixture.root,
            expectedUID: geteuid())
        #expect(token == "synthetic-linux-csrf")
    }

    @Test
    func `process list output resolves desktop csrf token through callback`() throws {
        let fixture = try Fixture(
            pid: 4242,
            exeTarget: Self.linuxDesktopPath,
            environ: "ANTIGRAVITY_SERVER_CSRF_TOKEN=synthetic-ps-csrf\0")
        defer { fixture.remove() }

        let output = "4242 \(Self.linuxDesktopCommand)\n"
        let results = try AntigravityStatusProbe.processInfos(
            fromProcessListOutput: output,
            scope: .appOnly,
            desktopCSRFToken: { entry in
                AntigravityStatusProbe.desktopCSRFToken(
                    for: entry,
                    procRoot: fixture.root,
                    expectedUID: geteuid())
            })
        let result = try #require(results.first)
        #expect(result.pid == 4242)
        #expect(result.csrfToken == "synthetic-ps-csrf")
    }

    @Test
    func `rejects non-app executable or mismatched owner uid`() throws {
        let nonApp = try Fixture(
            pid: 4243,
            exeTarget: "/usr/bin/helper",
            environ: "ANTIGRAVITY_SERVER_CSRF_TOKEN=should-not-read\0")
        defer { nonApp.remove() }

        let nonAppEntry = AntigravityStatusProbe.ProcessEntry(
            pid: 4243,
            command: Self.linuxDesktopCommand)
        #expect(AntigravityStatusProbe.desktopCSRFToken(
            for: nonAppEntry,
            procRoot: nonApp.root,
            expectedUID: geteuid()) == nil)

        let wrongOwner = try Fixture(
            pid: 4244,
            exeTarget: Self.linuxDesktopPath,
            environ: "ANTIGRAVITY_SERVER_CSRF_TOKEN=should-not-read\0")
        defer { wrongOwner.remove() }

        let wrongOwnerEntry = AntigravityStatusProbe.ProcessEntry(
            pid: 4244,
            command: Self.linuxDesktopCommand)
        #expect(AntigravityStatusProbe.desktopCSRFToken(
            for: wrongOwnerEntry,
            procRoot: wrongOwner.root,
            expectedUID: geteuid() &+ 1) == nil)
    }

    @Test
    func `rejects missing stat file`() throws {
        let fixture = try Fixture(
            pid: 4245,
            exeTarget: Self.linuxDesktopPath,
            environ: "ANTIGRAVITY_SERVER_CSRF_TOKEN=should-not-read\0",
            includeStat: false)
        defer { fixture.remove() }

        let entry = AntigravityStatusProbe.ProcessEntry(
            pid: 4245,
            command: Self.linuxDesktopCommand)
        #expect(AntigravityStatusProbe.desktopCSRFToken(
            for: entry,
            procRoot: fixture.root,
            expectedUID: geteuid()) == nil)
    }

    private struct Fixture {
        let root: URL

        init(
            pid: Int,
            exeTarget: String,
            environ: String,
            includeStat: Bool = true) throws
        {
            self.root = FileManager.default.temporaryDirectory
                .appendingPathComponent("codexbar-antigravity-desktop-auth-\(UUID().uuidString)", isDirectory: true)
            let procDir = self.root.appendingPathComponent(String(pid), isDirectory: true)
            try FileManager.default.createDirectory(at: procDir, withIntermediateDirectories: true)
            try FileManager.default.createSymbolicLink(
                atPath: procDir.appendingPathComponent("exe").path,
                withDestinationPath: exeTarget)
            try Data(environ.utf8).write(to: procDir.appendingPathComponent("environ"))
            if includeStat {
                // Fields after `(comm)` where index 19 is starttime (field 22 overall).
                let stat = "\(pid) (language_server) S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 987654 0 0\n"
                try Data(stat.utf8).write(to: procDir.appendingPathComponent("stat"))
            }
        }

        func remove() {
            try? FileManager.default.removeItem(at: self.root)
        }
    }
}
#endif
