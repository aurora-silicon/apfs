// SPDX-License-Identifier: MIT OR GPL-2.0-only
// A Linux virtual machine on Virtualization.framework, for measuring the
// driver at native speed and, later, for running it as a kernel module.
//
// The guest boots from a cloud image, takes its configuration from a NoCloud
// seed, and shares the repository over virtiofs. Commands arrive through that
// share rather than over the network, which keeps the harness independent of
// DHCP and SSH.

import Foundation
import Virtualization

struct Options {
    var disk: String
    var seed: String
    var share: String
    var cpus: Int
    var memoryGiB: UInt64
    var extraDisks: [String]
    var console: String?
}

func usage() -> Never {
    FileHandle.standardError.write("""
    usage: apfusevm --disk <raw> --seed <iso> --share <dir> \
    [--cpus N] [--memory GiB] [--attach <raw>]... [--console <path>]

    """.data(using: .utf8)!)
    exit(2)
}

func parse() -> Options {
    var disk: String?, seed: String?, share: String?
    var cpus = max(2, ProcessInfo.processInfo.processorCount - 2)
    var memory: UInt64 = 16
    var extra: [String] = []
    var console: String?

    var it = CommandLine.arguments.dropFirst().makeIterator()
    while let arg = it.next() {
        switch arg {
        case "--disk": disk = it.next()
        case "--seed": seed = it.next()
        case "--share": share = it.next()
        case "--cpus": cpus = Int(it.next() ?? "") ?? cpus
        case "--memory": memory = UInt64(it.next() ?? "") ?? memory
        case "--attach": if let d = it.next() { extra.append(d) }
        case "--console": console = it.next()
        default: usage()
        }
    }
    guard let disk, let seed, let share else { usage() }
    return Options(disk: disk, seed: seed, share: share, cpus: cpus,
                   memoryGiB: memory, extraDisks: extra, console: console)
}

func block(_ path: String, readOnly: Bool) throws -> VZVirtioBlockDeviceConfiguration {
    let url = URL(fileURLWithPath: path)
    let attachment = try VZDiskImageStorageDeviceAttachment(
        url: url, readOnly: readOnly,
        cachingMode: .automatic, synchronizationMode: .fsync)
    return VZVirtioBlockDeviceConfiguration(attachment: attachment)
}

let opts = parse()
let config = VZVirtualMachineConfiguration()
config.cpuCount = opts.cpus
config.memorySize = opts.memoryGiB * 1024 * 1024 * 1024

// EFI, with its variable store kept beside the disk so the boot entry sticks.
let bootLoader = VZEFIBootLoader()
let varsURL = URL(fileURLWithPath: opts.disk + ".efivars")
bootLoader.variableStore =
    FileManager.default.fileExists(atPath: varsURL.path)
    ? VZEFIVariableStore(url: varsURL)
    : try VZEFIVariableStore(creatingVariableStoreAt: varsURL)
config.bootLoader = bootLoader

var storage: [VZStorageDeviceConfiguration] = [
    try block(opts.disk, readOnly: false),
    try block(opts.seed, readOnly: true),
]
for d in opts.extraDisks {
    storage.append(try block(d, readOnly: false))
}
config.storageDevices = storage

// The repository, and anything the harness writes back.
let share = VZVirtioFileSystemDeviceConfiguration(tag: "share")
share.share = VZSingleDirectoryShare(
    directory: VZSharedDirectory(url: URL(fileURLWithPath: opts.share), readOnly: false))
config.directorySharingDevices = [share]

let network = VZVirtioNetworkDeviceConfiguration()
network.attachment = VZNATNetworkDeviceAttachment()
config.networkDevices = [network]

config.memoryBalloonDevices = [VZVirtioTraditionalMemoryBalloonDeviceConfiguration()]
config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]

let serial = VZVirtioConsoleDeviceSerialPortConfiguration()
if let path = opts.console {
    FileManager.default.createFile(atPath: path, contents: nil)
    // The framework rejects the shared null handle for reading, so give the
    // guest its own descriptor to find no input on.
    guard let out = FileHandle(forWritingAtPath: path),
          let sink = FileHandle(forReadingAtPath: "/dev/null")
    else {
        FileHandle.standardError.write("cannot open console \(path)\n".data(using: .utf8)!)
        exit(1)
    }
    serial.attachment = VZFileHandleSerialPortAttachment(
        fileHandleForReading: sink, fileHandleForWriting: out)
} else {
    serial.attachment = VZFileHandleSerialPortAttachment(
        fileHandleForReading: FileHandle.standardInput,
        fileHandleForWriting: FileHandle.standardOutput)
}
config.serialPorts = [serial]

do {
    try config.validate()
} catch {
    FileHandle.standardError.write("invalid configuration: \(error)\n".data(using: .utf8)!)
    exit(1)
}

final class Delegate: NSObject, VZVirtualMachineDelegate {
    func guestDidStop(_ vm: VZVirtualMachine) { exit(0) }
    func virtualMachine(_ vm: VZVirtualMachine, didStopWithError error: Error) {
        FileHandle.standardError.write("guest stopped: \(error)\n".data(using: .utf8)!)
        exit(1)
    }
}

let queue = DispatchQueue(label: "vm")
let vm = VZVirtualMachine(configuration: config, queue: queue)
let delegate = Delegate()
queue.sync { vm.delegate = delegate }

queue.async {
    vm.start { result in
        if case .failure(let error) = result {
            FileHandle.standardError.write("start failed: \(error)\n".data(using: .utf8)!)
            exit(1)
        }
    }
}

// Stop cleanly on a signal so the disk image is not left mid-write.
for sig in [SIGINT, SIGTERM] {
    signal(sig, SIG_IGN)
    let source = DispatchSource.makeSignalSource(signal: sig, queue: queue)
    source.setEventHandler {
        if vm.canRequestStop { try? vm.requestStop() } else { exit(0) }
    }
    source.resume()
    // Keep the source alive for the process's lifetime.
    withExtendedLifetime(source) {}
}

RunLoop.main.run()
