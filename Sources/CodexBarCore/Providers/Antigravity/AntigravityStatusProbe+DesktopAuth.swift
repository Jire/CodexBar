#if canImport(Darwin)
import Darwin

extension AntigravityStatusProbe {
    static func desktopCSRFToken(for entry: ProcessEntry) -> String? {
        guard let pid = Int32(exactly: entry.pid),
              let path = entry.executablePath,
              antigravityProcessKind(path) == .app,
              let before = DarwinProcessEnumerator.processInfo(pid: pid),
              before.pbi_uid == geteuid(),
              DarwinProcessEnumerator.executablePath(pid: pid) == path
        else { return nil }

        // Google's Hub 2.34.0/2.38.0 launcher puts only the local CSRF credential here.
        let name = "ANTIGRAVITY_SERVER_CSRF_TOKEN"
        let token = DarwinProcessEnumerator.environment(pid: pid, names: [name])?[name]
        guard let after = DarwinProcessEnumerator.processInfo(pid: pid),
              after.pbi_uid == before.pbi_uid,
              after.pbi_start_tvsec == before.pbi_start_tvsec,
              after.pbi_start_tvusec == before.pbi_start_tvusec,
              DarwinProcessEnumerator.executablePath(pid: pid) == path
        else { return nil }
        return token
    }
}
#elseif os(Linux)
import Foundation
#if canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#endif

extension AntigravityStatusProbe {
    static func desktopCSRFToken(
        for entry: ProcessEntry,
        procRoot: URL = URL(fileURLWithPath: "/proc", isDirectory: true),
        expectedUID: UInt32 = geteuid()) -> String?
    {
        guard let pid = Int32(exactly: entry.pid), pid > 0 else { return nil }
        guard let resolvedPath = Self.linuxExecutablePath(pid: pid, procRoot: procRoot) else { return nil }
        let path = entry.executablePath ?? resolvedPath
        guard resolvedPath == path,
              Self.antigravityProcessKind(path) == .app,
              Self.linuxProcessOwnerUID(pid: pid, procRoot: procRoot) == expectedUID,
              let beforeStart = Self.linuxProcessStartTime(pid: pid, procRoot: procRoot)
        else { return nil }

        // Google's Hub 2.34.0/2.38.0 launcher puts only the local CSRF credential here.
        let name = "ANTIGRAVITY_SERVER_CSRF_TOKEN"
        let token = PiProcessEnvironment.readLinuxEnvironment(
            pid: pid,
            procRoot: procRoot,
            names: [name])?[name]
        guard Self.linuxProcessOwnerUID(pid: pid, procRoot: procRoot) == expectedUID,
              Self.linuxProcessStartTime(pid: pid, procRoot: procRoot) == beforeStart,
              Self.linuxExecutablePath(pid: pid, procRoot: procRoot) == path
        else { return nil }
        return token
    }

    private static func linuxExecutablePath(pid: Int32, procRoot: URL) -> String? {
        let exeURL = procRoot
            .appendingPathComponent(String(pid), isDirectory: true)
            .appendingPathComponent("exe")
        guard let destination = try? FileManager.default.destinationOfSymbolicLink(atPath: exeURL.path),
              !destination.isEmpty
        else { return nil }
        return destination
    }

    private static func linuxProcessOwnerUID(pid: Int32, procRoot: URL) -> UInt32? {
        let procDir = procRoot.appendingPathComponent(String(pid), isDirectory: true)
        guard let attributes = try? FileManager.default.attributesOfItem(atPath: procDir.path) else { return nil }
        return (attributes[.ownerAccountID] as? NSNumber)?.uint32Value
    }

    private static func linuxProcessStartTime(pid: Int32, procRoot: URL) -> UInt64? {
        let statURL = procRoot
            .appendingPathComponent(String(pid), isDirectory: true)
            .appendingPathComponent("stat")
        guard let stat = try? String(contentsOfFile: statURL.path, encoding: .utf8),
              let commandEnd = stat.lastIndex(of: ")")
        else { return nil }
        let fields = stat[stat.index(after: commandEnd)...].split(whereSeparator: \.isWhitespace)
        guard fields.count > 19 else { return nil }
        return UInt64(fields[19])
    }
}
#endif
