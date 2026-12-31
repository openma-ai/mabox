import Darwin
import Dispatch
import Foundation
import Virtualization

// MARK: - Configuration Schema

struct ShareConfig: Decodable {
    let tag: String
    let host_path: String
    let read_only: Bool
}

struct ExtraDiskConfig: Decodable {
    let path: String
    let read_only: Bool
    let sync_full: Bool?
}

struct VmConfig: Decodable {
    let guest_os: String?
    let kernel_path: String?
    let initrd_path: String?
    let boot_args: String?
    let rootfs_path: String
    let extra_disks: [ExtraDiskConfig]?
    let hardware_model_path: String?
    let auxiliary_storage_path: String?
    let display_width: Int?
    let display_height: Int?
    let display_ppi: Int?
    let enable_keyboard_mouse: Bool?
    let console_log_path: String
    let ctl_socket_path: String
    let vsock_socket_path: String
    let proxy_vsock_port: UInt32
    let mesh_vsock_port: UInt32?
    let vcpu_count: Int
    let memory_mib: UInt64
    let machine_identifier_path: String
    let restore_state_path: String?
    let shares: [ShareConfig]?
    let enable_nat: Bool?
    let enable_rosetta: Bool?
}

struct ControlCommand: Decodable {
    let cmd: String
    let state_path: String?
    let target_bytes: UInt64?
}

// MARK: - POSIX Unix Domain Socket Helpers

func createUnixListener(path: String) throws -> Int32 {
    unlink(path)
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else {
        throw NSError(
            domain: NSPOSIXErrorDomain,
            code: Int(errno),
            userInfo: [NSLocalizedDescriptionKey: "socket(AF_UNIX) failed: \(String(cString: strerror(errno)))"]
        )
    }
    var noSigPipe: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let pathBytes = Array(path.utf8)
    let maxLen = MemoryLayout.size(ofValue: addr.sun_path) - 1
    guard pathBytes.count <= maxLen else {
        close(fd)
        throw NSError(
            domain: "mabox.vz",
            code: 2,
            userInfo: [NSLocalizedDescriptionKey: "unix socket path exceeds \(maxLen) bytes: \(path)"]
        )
    }
    withUnsafeMutableBytes(of: &addr.sun_path) { rawBuf in
        for (i, byte) in pathBytes.enumerated() {
            rawBuf[i] = byte
        }
        rawBuf[pathBytes.count] = 0
    }

    let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
    let bindResult = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
            bind(fd, sockPtr, addrLen)
        }
    }
    guard bindResult == 0 else {
        let err = errno
        close(fd)
        throw NSError(
            domain: NSPOSIXErrorDomain,
            code: Int(err),
            userInfo: [NSLocalizedDescriptionKey: "bind(\(path)) failed: \(String(cString: strerror(err)))"]
        )
    }
    guard listen(fd, 128) == 0 else {
        let err = errno
        close(fd)
        throw NSError(
            domain: NSPOSIXErrorDomain,
            code: Int(err),
            userInfo: [NSLocalizedDescriptionKey: "listen(\(path)) failed: \(String(cString: strerror(err)))"]
        )
    }
    return fd
}

func connectUnixSocket(path: String) -> Int32 {
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { return -1 }
    var noSigPipe: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let pathBytes = Array(path.utf8)
    let maxLen = MemoryLayout.size(ofValue: addr.sun_path) - 1
    guard pathBytes.count <= maxLen else {
        close(fd)
        return -1
    }
    withUnsafeMutableBytes(of: &addr.sun_path) { rawBuf in
        for (i, byte) in pathBytes.enumerated() {
            rawBuf[i] = byte
        }
        rawBuf[pathBytes.count] = 0
    }
    let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
    let rc = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
            connect(fd, sockPtr, addrLen)
        }
    }
    if rc != 0 {
        close(fd)
        return -1
    }
    return fd
}

func writeAll(fd: Int32, bytes: UnsafePointer<UInt8>, count: Int) -> Bool {
    var written = 0
    while written < count {
        let n = Darwin.write(fd, bytes.advanced(by: written), count - written)
        if n < 0 {
            if errno == EINTR { continue }
            return false
        }
        if n == 0 { return false }
        written += n
    }
    return true
}

func writeString(fd: Int32, text: String) -> Bool {
    let data = Array(text.utf8)
    return data.withUnsafeBufferPointer { buf in
        guard let base = buf.baseAddress else { return true }
        return writeAll(fd: fd, bytes: base, count: buf.count)
    }
}

func readLine(fd: Int32, maxBytes: Int = 65536) -> String? {
    var bytes: [UInt8] = []
    bytes.reserveCapacity(128)
    var ch: UInt8 = 0
    while bytes.count < maxBytes {
        let n = Darwin.read(fd, &ch, 1)
        if n < 0 {
            if errno == EINTR { continue }
            return nil
        }
        if n == 0 {
            if bytes.isEmpty { return nil }
            break
        }
        if ch == 0x0A { // '\n'
            break
        }
        if ch != 0x0D { // skip '\r'
            bytes.append(ch)
        }
    }
    return String(bytes: bytes, encoding: .utf8)
}

func copyStream(from srcFd: Int32, to dstFd: Int32) {
    var buffer = [UInt8](repeating: 0, count: 64 * 1024)
    while true {
        let n = buffer.withUnsafeMutableBufferPointer { buf in
            Darwin.read(srcFd, buf.baseAddress, buf.count)
        }
        if n < 0 {
            if errno == EINTR { continue }
            break
        }
        if n == 0 {
            break
        }
        let ok = buffer.withUnsafeBufferPointer { buf in
            writeAll(fd: dstFd, bytes: buf.baseAddress!, count: n)
        }
        if !ok {
            break
        }
    }
    _ = Darwin.shutdown(dstFd, SHUT_WR)
}

let sharedSpliceQueue = DispatchQueue(label: "mabox.vz.splice", attributes: .concurrent)

/// Bidirectionally splices a Unix socket fd and a `VZVirtioSocketConnection`,
/// retaining the connection object until both directions complete so its fd
/// stays open for the entire transfer.
func spliceSocketAndVsock(udsFd: Int32, connection: VZVirtioSocketConnection) {
    let vzFd = connection.fileDescriptor
    var noSigPipe: Int32 = 1
    setsockopt(udsFd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
    setsockopt(vzFd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

    let group = DispatchGroup()

    group.enter()
    sharedSpliceQueue.async {
        copyStream(from: udsFd, to: vzFd)
        group.leave()
    }

    group.enter()
    sharedSpliceQueue.async {
        copyStream(from: vzFd, to: udsFd)
        group.leave()
    }

    group.notify(queue: sharedSpliceQueue) {
        // Retain `connection` explicitly until here so `vzFd` is not closed early.
        _ = connection.destinationPort
        close(udsFd)
    }
}

// MARK: - Guest->Host Vsock Listener (mabox-proxy egress port 1025)

final class VsockProxyDelegate: NSObject, VZVirtioSocketListenerDelegate {
    let targetUdsPath: String

    init(targetUdsPath: String) {
        self.targetUdsPath = targetUdsPath
    }

    func listener(
        _ listener: VZVirtioSocketListener,
        shouldAcceptNewConnection connection: VZVirtioSocketConnection,
        from socketDevice: VZVirtioSocketDevice
    ) -> Bool {
        let udsFd = connectUnixSocket(path: targetUdsPath)
        guard udsFd >= 0 else {
            return false
        }
        spliceSocketAndVsock(udsFd: udsFd, connection: connection)
        return true
    }
}

// MARK: - Parent-Death Watchdogs

struct WatchdogHandles {
    let stdinSource: DispatchSourceRead?
    let parentProcessSource: DispatchSourceProcess?
}

/// Installs redundant parent-death watchdogs so `mabox-vz-helper` can never
/// linger as an orphan VM if its parent crashes, panics, or receives `SIGKILL`:
/// 1. Pipe/socket `stdin` EOF monitor (immune to PID reuse and startup races).
/// 2. Parent PID `.exit` kqueue process monitor with immediate `getppid()`
///    re-check to close the startup race window.
func installParentDeathWatchdogs(
    initialParentPid: pid_t,
    queue: DispatchQueue,
    onParentDeath: @escaping (String) -> Void
) -> WatchdogHandles {
    var stdinSource: DispatchSourceRead? = nil
    var stdinStat = stat()
    if fstat(STDIN_FILENO, &stdinStat) == 0 {
        let mode = stdinStat.st_mode & S_IFMT
        if mode == S_IFIFO || mode == S_IFSOCK {
            let flags = fcntl(STDIN_FILENO, F_GETFL)
            if flags >= 0 {
                _ = fcntl(STDIN_FILENO, F_SETFL, flags | O_NONBLOCK)
            }
            let src = DispatchSource.makeReadSource(fileDescriptor: STDIN_FILENO, queue: queue)
            src.setEventHandler {
                var buf = [UInt8](repeating: 0, count: 64)
                while true {
                    let n = Darwin.read(STDIN_FILENO, &buf, buf.count)
                    if n == 0 {
                        src.cancel()
                        onParentDeath("stdin-eof")
                        return
                    }
                    if n < 0 {
                        let err = errno
                        if err == EINTR {
                            continue
                        }
                        if err == EAGAIN || err == EWOULDBLOCK {
                            return
                        }
                        src.cancel()
                        onParentDeath("stdin-error-\(err)")
                        return
                    }
                }
            }
            src.resume()
            stdinSource = src
        }
    }

    var parentProcessSource: DispatchSourceProcess? = nil
    if initialParentPid > 1 {
        let procSrc = DispatchSource.makeProcessSource(
            identifier: initialParentPid,
            eventMask: .exit,
            queue: queue
        )
        procSrc.setEventHandler {
            procSrc.cancel()
            onParentDeath("parent-pid-\(initialParentPid)-exit")
        }
        procSrc.resume()
        parentProcessSource = procSrc

        // Close startup race: if parent already exited before the process source
        // was registered, our ppid will have changed (typically to launchd PID 1).
        if getppid() != initialParentPid {
            procSrc.cancel()
            onParentDeath("parent-pid-\(initialParentPid)-reparented")
        }
    }

    return WatchdogHandles(
        stdinSource: stdinSource,
        parentProcessSource: parentProcessSource
    )
}

// MARK: - VM Delegate

final class VmLifecycleDelegate: NSObject, VZVirtualMachineDelegate {
    let ctlSocketPath: String
    let vsockSocketPath: String
    let isShuttingDown: () -> Bool

    init(ctlSocketPath: String, vsockSocketPath: String, isShuttingDown: @escaping () -> Bool) {
        self.ctlSocketPath = ctlSocketPath
        self.vsockSocketPath = vsockSocketPath
        self.isShuttingDown = isShuttingDown
    }

    func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        if isShuttingDown() {
            return
        }
        unlink(ctlSocketPath)
        unlink(vsockSocketPath)
        exit(0)
    }

    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        fputs("mabox-vz-helper: VM stopped with error: \(error.localizedDescription)\n", stderr)
        if isShuttingDown() {
            return
        }
        unlink(ctlSocketPath)
        unlink(vsockSocketPath)
        exit(1)
    }
}

// MARK: - JSON Response Encoding

func jsonResponse(ok: Bool, state: String? = nil, error: String? = nil) -> String {
    var obj: [String: Any] = ["ok": ok]
    if let state = state { obj["state"] = state }
    if let error = error { obj["error"] = error }
    if let data = try? JSONSerialization.data(withJSONObject: obj),
       let text = String(data: data, encoding: .utf8) {
        return text + "\n"
    }
    return ok ? "{\"ok\":true}\n" : "{\"ok\":false,\"error\":\"serialization failure\"}\n"
}

func vmStateName(_ state: VZVirtualMachine.State) -> String {
    switch state {
    case .stopped: return "stopped"
    case .running: return "running"
    case .paused: return "paused"
    case .error: return "error"
    case .starting: return "starting"
    case .pausing: return "pausing"
    case .resuming: return "resuming"
    case .stopping: return "stopping"
    case .saving: return "saving"
    case .restoring: return "restoring"
    @unknown default: return "unknown"
    }
}

// MARK: - Main Entry Point

func parseConfigPath() -> String? {
    let args = CommandLine.arguments
    if args.count == 2 && args[1] == "--probe" {
        let supported = VZVirtualMachine.isSupported
        var saveRestore = false
        var rosetta = false
        var macosGuest = false
        var maxMacosVms = 0
        #if arch(arm64)
        if #available(macOS 14.0, *) {
            saveRestore = supported
        }
        if #available(macOS 13.0, *) {
            rosetta = VZLinuxRosettaDirectoryShare.availability == .installed
            macosGuest = supported
            maxMacosVms = supported ? 2 : 0
        }
        #endif
        print("{\"supported\":\(supported ? "true" : "false"),\"save_restore\":\(saveRestore ? "true" : "false"),\"rosetta\":\(rosetta ? "true" : "false"),\"macos_guest\":\(macosGuest ? "true" : "false"),\"max_macos_vms\":\(maxMacosVms)}")
        exit(0)
    }
    for i in 1..<args.count {
        if args[i] == "--config" && i + 1 < args.count {
            return args[i + 1]
        }
    }
    return nil
}

func main() {
    signal(SIGPIPE, SIG_IGN)
    let initialParentPid = getppid()

    guard let configPath = parseConfigPath() else {
        fputs("usage: mabox-vz-helper [--probe | --config <config.json>]\n", stderr)
        exit(2)
    }

    guard VZVirtualMachine.isSupported else {
        fputs("mabox-vz-helper: Apple Virtualization.framework is not supported on this host\n", stderr)
        exit(1)
    }

    let config: VmConfig
    do {
        let data = try Data(contentsOf: URL(fileURLWithPath: configPath))
        config = try JSONDecoder().decode(VmConfig.self, from: data)
    } catch {
        fputs("mabox-vz-helper: failed to load config: \(error.localizedDescription)\n", stderr)
        exit(1)
    }

    // Build VZVirtualMachineConfiguration
    let vzConfig = VZVirtualMachineConfiguration()
    vzConfig.cpuCount = max(1, min(config.vcpu_count, VZVirtualMachineConfiguration.maximumAllowedCPUCount))
    let memBytes = max(
        VZVirtualMachineConfiguration.minimumAllowedMemorySize,
        min(config.memory_mib * 1024 * 1024, VZVirtualMachineConfiguration.maximumAllowedMemorySize)
    )
    vzConfig.memorySize = memBytes

    let isMacosGuest = (config.guest_os ?? "linux").lowercased() == "macos"
    let idURL = URL(fileURLWithPath: config.machine_identifier_path)

    if isMacosGuest {
        #if arch(arm64)
        if #available(macOS 13.0, *) {
            guard let hwModelPath = config.hardware_model_path, !hwModelPath.isEmpty else {
                fputs("mabox-vz-helper: macOS guest requires hardware_model_path\n", stderr)
                exit(1)
            }
            guard let auxPath = config.auxiliary_storage_path, !auxPath.isEmpty else {
                fputs("mabox-vz-helper: macOS guest requires auxiliary_storage_path\n", stderr)
                exit(1)
            }
            guard let hwData = try? Data(contentsOf: URL(fileURLWithPath: hwModelPath)),
                  let hwModel = VZMacHardwareModel(dataRepresentation: hwData) else {
                fputs("mabox-vz-helper: failed to decode VZMacHardwareModel from \(hwModelPath)\n", stderr)
                exit(1)
            }
            guard hwModel.isSupported else {
                fputs("mabox-vz-helper: VZMacHardwareModel is not supported on this Apple Silicon host\n", stderr)
                exit(1)
            }
            let macPlatform = VZMacPlatformConfiguration()
            macPlatform.hardwareModel = hwModel
            macPlatform.auxiliaryStorage = VZMacAuxiliaryStorage(contentsOf: URL(fileURLWithPath: auxPath))
            if let existingData = try? Data(contentsOf: idURL),
               let existingId = VZMacMachineIdentifier(dataRepresentation: existingData) {
                macPlatform.machineIdentifier = existingId
            } else {
                let freshId = VZMacMachineIdentifier()
                try? freshId.dataRepresentation.write(to: idURL, options: .atomic)
                macPlatform.machineIdentifier = freshId
            }
            vzConfig.platform = macPlatform
            vzConfig.bootLoader = VZMacOSBootLoader()

            let graphics = VZMacGraphicsDeviceConfiguration()
            let display = VZMacGraphicsDisplayConfiguration(
                widthInPixels: config.display_width ?? 1920,
                heightInPixels: config.display_height ?? 1080,
                pixelsPerInch: config.display_ppi ?? 144
            )
            graphics.displays = [display]
            vzConfig.graphicsDevices = [graphics]

            if config.enable_keyboard_mouse ?? true {
                vzConfig.keyboards = [VZUSBKeyboardConfiguration()]
                vzConfig.pointingDevices = [VZUSBScreenCoordinatePointingDeviceConfiguration()]
            }
        } else {
            fputs("mabox-vz-helper: macOS guest VMs require macOS 13+ on Apple Silicon\n", stderr)
            exit(1)
        }
        #else
        fputs("mabox-vz-helper: macOS guest VMs require Apple Silicon (arm64)\n", stderr)
        exit(1)
        #endif
    } else {
        // Generic platform with persisted machine identifier (required for save/restore parity).
        let platform = VZGenericPlatformConfiguration()
        if let existingData = try? Data(contentsOf: idURL),
           let existingId = VZGenericMachineIdentifier(dataRepresentation: existingData) {
            platform.machineIdentifier = existingId
        } else {
            let freshId = VZGenericMachineIdentifier()
            try? freshId.dataRepresentation.write(to: idURL, options: .atomic)
            platform.machineIdentifier = freshId
        }
        vzConfig.platform = platform

        // Linux direct kernel boot
        guard let kernelPath = config.kernel_path, !kernelPath.isEmpty else {
            fputs("mabox-vz-helper: Linux guest requires kernel_path\n", stderr)
            exit(1)
        }
        let bootLoader = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: kernelPath))
        bootLoader.commandLine = config.boot_args ?? ""
        if let initrd = config.initrd_path, !initrd.isEmpty {
            bootLoader.initialRamdiskURL = URL(fileURLWithPath: initrd)
        }
        vzConfig.bootLoader = bootLoader
    }

    // Rootfs + optional extra Virtio block devices (/dev/vda, /dev/vdb, ...)
    do {
        var storageDevices: [VZStorageDeviceConfiguration] = []
        let diskAttachment = try VZDiskImageStorageDeviceAttachment(
            url: URL(fileURLWithPath: config.rootfs_path),
            readOnly: false,
            cachingMode: .cached,
            synchronizationMode: .none
        )
        storageDevices.append(VZVirtioBlockDeviceConfiguration(attachment: diskAttachment))
        if let extraDisks = config.extra_disks {
            for extra in extraDisks {
                let syncMode: VZDiskImageSynchronizationMode = (extra.sync_full ?? false) ? .full : .none
                let extraAttachment = try VZDiskImageStorageDeviceAttachment(
                    url: URL(fileURLWithPath: extra.path),
                    readOnly: extra.read_only,
                    cachingMode: .cached,
                    synchronizationMode: syncMode
                )
                storageDevices.append(VZVirtioBlockDeviceConfiguration(attachment: extraAttachment))
            }
        }
        vzConfig.storageDevices = storageDevices
    } catch {
        fputs("mabox-vz-helper: failed to attach block storage: \(error.localizedDescription)\n", stderr)
        exit(1)
    }

    // Virtio serial console to log file (Linux guests only; macOS guests boot headless via VZMacGraphicsDevice)
    if !isMacosGuest {
        do {
            let serial = VZVirtioConsoleDeviceSerialPortConfiguration()
            serial.attachment = try VZFileSerialPortAttachment(
                url: URL(fileURLWithPath: config.console_log_path),
                append: true
            )
            vzConfig.serialPorts = [serial]
        } catch {
            fputs("mabox-vz-helper: failed to configure serial log: \(error.localizedDescription)\n", stderr)
            exit(1)
        }
    }

    // Virtio-VSOCK + Entropy + Memory Balloon
    vzConfig.socketDevices = [VZVirtioSocketDeviceConfiguration()]
    vzConfig.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
    vzConfig.memoryBalloonDevices = [VZVirtioTraditionalMemoryBalloonDeviceConfiguration()]

    // Optional VirtioFS directory shares + optional Rosetta 2 for Linux x86_64 binaries
    var directoryDevices: [VZDirectorySharingDeviceConfiguration] = []
    if let shares = config.shares, !shares.isEmpty {
        for share in shares {
            let sharedDir = VZSharedDirectory(url: URL(fileURLWithPath: share.host_path), readOnly: share.read_only)
            let fsDev = VZVirtioFileSystemDeviceConfiguration(tag: share.tag)
            fsDev.share = VZSingleDirectoryShare(directory: sharedDir)
            directoryDevices.append(fsDev)
        }
    }
    if !isMacosGuest && config.enable_rosetta == true {
        #if arch(arm64)
        if #available(macOS 13.0, *) {
            if VZLinuxRosettaDirectoryShare.availability == .installed,
               let rosettaShare = try? VZLinuxRosettaDirectoryShare() {
                let rosettaDev = VZVirtioFileSystemDeviceConfiguration(tag: "rosetta")
                rosettaDev.share = rosettaShare
                directoryDevices.append(rosettaDev)
            }
        }
        #endif
    }
    if !directoryDevices.isEmpty {
        vzConfig.directorySharingDevices = directoryDevices
    }

    // Optional NAT networking (disabled by default: air-gapped VM using vsock mabox-proxy)
    if config.enable_nat == true {
        let net = VZVirtioNetworkDeviceConfiguration()
        net.attachment = VZNATNetworkDeviceAttachment()
        vzConfig.networkDevices = [net]
    }

    do {
        try vzConfig.validate()
    } catch {
        fputs("mabox-vz-helper: invalid VM configuration: \(error.localizedDescription)\n", stderr)
        exit(1)
    }

    let vmQueue = DispatchQueue(label: "mabox.vz.vm")
    let shutdownFallbackQueue = DispatchQueue(label: "mabox.vz.shutdown.fallback")
    let vm = VZVirtualMachine(configuration: vzConfig, queue: vmQueue)
    var isShuttingDown = false

    func cleanupSockets() {
        unlink(config.ctl_socket_path)
        unlink(config.vsock_socket_path)
    }

    func shutdownVmAndExit(reason: String, beforeExit: ((String) -> Void)? = nil) {
        vmQueue.async {
            if isShuttingDown {
                beforeExit?(jsonResponse(ok: true, state: "stopping"))
                return
            }
            isShuttingDown = true
            fputs("mabox-vz-helper: shutting down (\(reason))\n", stderr)
            cleanupSockets()

            // Bounded hard fallback so a wedged vm.stop() can never strand an orphan VM.
            shutdownFallbackQueue.asyncAfter(deadline: .now() + .seconds(2)) {
                fputs("mabox-vz-helper: hard exit fallback after timeout (\(reason))\n", stderr)
                cleanupSockets()
                _exit(0)
            }

            let finish: (String) -> Void = { reply in
                beforeExit?(reply)
                cleanupSockets()
                exit(0)
            }

            if vm.canStop {
                vm.stop { err in
                    if let err = err {
                        fputs("mabox-vz-helper: vm.stop error (\(reason)): \(err.localizedDescription)\n", stderr)
                        finish(jsonResponse(ok: false, error: err.localizedDescription))
                    } else {
                        finish(jsonResponse(ok: true, state: "stopped"))
                    }
                }
            } else {
                finish(jsonResponse(ok: true, state: vmStateName(vm.state)))
            }
        }
    }

    let vmDelegate = VmLifecycleDelegate(
        ctlSocketPath: config.ctl_socket_path,
        vsockSocketPath: config.vsock_socket_path,
        isShuttingDown: { isShuttingDown }
    )
    vm.delegate = vmDelegate

    // Install SIGTERM / SIGINT and parent-death watchdogs before starting the VM
    // so parent death during startup/restore also tears down cleanly.
    signal(SIGTERM, SIG_IGN)
    let termSrc = DispatchSource.makeSignalSource(signal: SIGTERM, queue: vmQueue)
    termSrc.setEventHandler {
        shutdownVmAndExit(reason: "SIGTERM")
    }
    termSrc.resume()

    signal(SIGINT, SIG_IGN)
    let intSrc = DispatchSource.makeSignalSource(signal: SIGINT, queue: vmQueue)
    intSrc.setEventHandler {
        shutdownVmAndExit(reason: "SIGINT")
    }
    intSrc.resume()

    let watchdogs = installParentDeathWatchdogs(
        initialParentPid: initialParentPid,
        queue: vmQueue,
        onParentDeath: { reason in
            shutdownVmAndExit(reason: reason)
        }
    )

    // Bind guest->host vsock proxy listener on proxy_vsock_port (default 1025)
    let proxyUdsPath = "\(config.vsock_socket_path)_\(config.proxy_vsock_port)"
    let proxyListener = VZVirtioSocketListener()
    let proxyDelegate = VsockProxyDelegate(targetUdsPath: proxyUdsPath)
    proxyListener.delegate = proxyDelegate

    // Optional guest->host vsock private-mesh listener (default 1030)
    var meshListener: VZVirtioSocketListener? = nil
    var meshDelegate: VsockProxyDelegate? = nil
    if let meshPort = config.mesh_vsock_port, meshPort > 0 {
        let meshUdsPath = "\(config.vsock_socket_path)_\(meshPort)"
        let listener = VZVirtioSocketListener()
        let delegate = VsockProxyDelegate(targetUdsPath: meshUdsPath)
        listener.delegate = delegate
        meshListener = listener
        meshDelegate = delegate
    }

    let setupSem = DispatchSemaphore(value: 0)
    var setupError: Error? = nil

    vmQueue.async {
        if let socketDevice = vm.socketDevices.first as? VZVirtioSocketDevice {
            socketDevice.setSocketListener(proxyListener, forPort: config.proxy_vsock_port)
            if let meshPort = config.mesh_vsock_port, let listener = meshListener {
                socketDevice.setSocketListener(listener, forPort: meshPort)
            }
        }
        if let restorePath = config.restore_state_path, !restorePath.isEmpty {
            #if arch(arm64)
            if #available(macOS 14.0, *) {
                vm.restoreMachineStateFrom(url: URL(fileURLWithPath: restorePath)) { err in
                    if let err = err {
                        setupError = err
                        setupSem.signal()
                        return
                    }
                    vm.resume { resumeResult in
                        if case .failure(let resumeErr) = resumeResult {
                            setupError = resumeErr
                        }
                        setupSem.signal()
                    }
                }
            } else {
                setupError = NSError(
                    domain: "mabox.vz",
                    code: 10,
                    userInfo: [NSLocalizedDescriptionKey: "VM state restore requires macOS 14+ on Apple Silicon"]
                )
                setupSem.signal()
            }
            #else
            setupError = NSError(
                domain: "mabox.vz",
                code: 10,
                userInfo: [NSLocalizedDescriptionKey: "VM state restore requires Apple Silicon (arm64)"]
            )
            setupSem.signal()
            #endif
        } else {
            vm.start { result in
                if case .failure(let err) = result {
                    setupError = err
                }
                setupSem.signal()
            }
        }
    }
    setupSem.wait()

    if let err = setupError {
        fputs("mabox-vz-helper: VM startup failed: \(err.localizedDescription)\n", stderr)
        exit(1)
    }

    // Create host->guest vsock UDS bridge (Firecracker CONNECT <port> protocol)
    let vsockListenFd: Int32
    let ctlListenFd: Int32
    do {
        vsockListenFd = try createUnixListener(path: config.vsock_socket_path)
        ctlListenFd = try createUnixListener(path: config.ctl_socket_path)
    } catch {
        fputs("mabox-vz-helper: failed to bind unix sockets: \(error.localizedDescription)\n", stderr)
        exit(1)
    }

    // Accept host->guest vsock CONNECT requests concurrently
    let vsockAcceptQueue = DispatchQueue(label: "mabox.vz.vsock.accept", attributes: .concurrent)
    vsockAcceptQueue.async {
        while true {
            let clientFd = Darwin.accept(vsockListenFd, nil, nil)
            if clientFd < 0 {
                if errno == EINTR { continue }
                break
            }
            vsockAcceptQueue.async {
                guard let line = readLine(fd: clientFd, maxBytes: 256) else {
                    close(clientFd)
                    return
                }
                let parts = line.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: " ")
                guard parts.count == 2, parts[0] == "CONNECT", let port = UInt32(parts[1]) else {
                    _ = writeString(fd: clientFd, text: "ERR invalid handshake\n")
                    close(clientFd)
                    return
                }

                let connSem = DispatchSemaphore(value: 0)
                var connected: VZVirtioSocketConnection? = nil
                var connectError: Error? = nil

                vmQueue.async {
                    guard let socketDevice = vm.socketDevices.first as? VZVirtioSocketDevice else {
                        connectError = NSError(
                            domain: "mabox.vz",
                            code: 11,
                            userInfo: [NSLocalizedDescriptionKey: "no virtio socket device"]
                        )
                        connSem.signal()
                        return
                    }
                    socketDevice.connect(toPort: port) { result in
                        switch result {
                        case .success(let conn):
                            connected = conn
                        case .failure(let err):
                            connectError = err
                        }
                        connSem.signal()
                    }
                }
                connSem.wait()

                guard let vzConn = connected else {
                    let msg = connectError?.localizedDescription ?? "vsock connect failed"
                    _ = writeString(fd: clientFd, text: "ERR \(msg)\n")
                    close(clientFd)
                    return
                }
                guard writeString(fd: clientFd, text: "OK \(port)\n") else {
                    close(clientFd)
                    return
                }
                spliceSocketAndVsock(udsFd: clientFd, connection: vzConn)
            }
        }
    }

    // Control socket accept loop (JSON-line commands)
    let ctlQueue = DispatchQueue(label: "mabox.vz.ctl")
    ctlQueue.async {
        while true {
            let clientFd = Darwin.accept(ctlListenFd, nil, nil)
            if clientFd < 0 {
                if errno == EINTR { continue }
                break
            }
            defer { close(clientFd) }
            guard let line = readLine(fd: clientFd, maxBytes: 65536),
                  let data = line.data(using: .utf8),
                  let cmd = try? JSONDecoder().decode(ControlCommand.self, from: data) else {
                _ = writeString(fd: clientFd, text: jsonResponse(ok: false, error: "invalid command JSON"))
                continue
            }

            if cmd.cmd == "stop" {
                let stopSem = DispatchSemaphore(value: 0)
                shutdownVmAndExit(reason: "ctl-stop") { stopReply in
                    _ = writeString(fd: clientFd, text: stopReply)
                    stopSem.signal()
                }
                stopSem.wait()
                break
            }

            let sem = DispatchSemaphore(value: 0)
            var reply = jsonResponse(ok: false, error: "unhandled command")

            vmQueue.async {
                switch cmd.cmd {
                case "status":
                    reply = jsonResponse(ok: true, state: vmStateName(vm.state))
                    sem.signal()

                case "pause":
                    if vm.state == .paused {
                        reply = jsonResponse(ok: true, state: "paused")
                        sem.signal()
                    } else {
                        vm.pause { result in
                            switch result {
                            case .success:
                                reply = jsonResponse(ok: true, state: "paused")
                            case .failure(let err):
                                reply = jsonResponse(ok: false, error: err.localizedDescription)
                            }
                            sem.signal()
                        }
                    }

                case "resume":
                    if vm.state == .running {
                        reply = jsonResponse(ok: true, state: "running")
                        sem.signal()
                    } else {
                        vm.resume { result in
                            switch result {
                            case .success:
                                reply = jsonResponse(ok: true, state: "running")
                            case .failure(let err):
                                reply = jsonResponse(ok: false, error: err.localizedDescription)
                            }
                            sem.signal()
                        }
                    }

                case "save":
                    guard let statePath = cmd.state_path, !statePath.isEmpty else {
                        reply = jsonResponse(ok: false, error: "save requires state_path")
                        sem.signal()
                        return
                    }
                    #if arch(arm64)
                    if #available(macOS 14.0, *) {
                        unlink(statePath)
                        vm.saveMachineStateTo(url: URL(fileURLWithPath: statePath)) { err in
                            if let err = err {
                                reply = jsonResponse(ok: false, error: err.localizedDescription)
                            } else {
                                reply = jsonResponse(ok: true, state: vmStateName(vm.state))
                            }
                            sem.signal()
                        }
                    } else {
                        reply = jsonResponse(ok: false, error: "saveMachineStateTo requires macOS 14+ on Apple Silicon")
                        sem.signal()
                    }
                    #else
                    reply = jsonResponse(ok: false, error: "saveMachineStateTo requires Apple Silicon (arm64)")
                    sem.signal()
                    #endif

                case "balloon":
                    guard let targetBytes = cmd.target_bytes else {
                        reply = jsonResponse(ok: false, error: "balloon requires target_bytes")
                        sem.signal()
                        return
                    }
                    if let balloon = vm.memoryBalloonDevices.first as? VZVirtioTraditionalMemoryBalloonDevice {
                        balloon.targetVirtualMachineMemorySize = targetBytes
                        reply = jsonResponse(ok: true, state: vmStateName(vm.state))
                    } else {
                        reply = jsonResponse(ok: false, error: "no virtio memory balloon device")
                    }
                    sem.signal()

                default:
                    reply = jsonResponse(ok: false, error: "unknown cmd: \(cmd.cmd)")
                    sem.signal()
                }
            }

            sem.wait()
            _ = writeString(fd: clientFd, text: reply)
        }
    }

    // Keep references alive for the process lifetime.
    withExtendedLifetime((vmDelegate, proxyListener, proxyDelegate, meshListener, meshDelegate, termSrc, intSrc, watchdogs)) {
        dispatchMain()
    }
}

main()
