import Foundation
import Virtualization
let folder=URL(fileURLWithPath:CommandLine.arguments[1],isDirectory:true)
let nvram=folder.appendingPathComponent("efi_vars.fd")
if !FileManager.default.fileExists(atPath:nvram.path) {_ = try VZEFIVariableStore(creatingVariableStoreAt:nvram)}
let identifier=folder.appendingPathComponent("machine-id.bin")
if !FileManager.default.fileExists(atPath:identifier.path) {try VZGenericMachineIdentifier().dataRepresentation.write(to:identifier)}
print("Virtual firmware initialized")
