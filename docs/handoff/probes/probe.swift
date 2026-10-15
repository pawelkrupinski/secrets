import CryptoKit
import Foundation
import Darwin

func walk(_ start: pid_t) {
    var pid = start
    for _ in 0..<12 {
        var buf = [Int8](repeating: 0, count: 4096)
        let n = proc_pidpath(pid, &buf, UInt32(buf.count))
        var info = proc_bsdinfo()
        let sz = Int32(MemoryLayout<proc_bsdinfo>.size)
        let r = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sz)
        let path = n > 0 ? String(cString: buf) : "<pidpath failed errno \(errno)>"
        let bsd = r == sz ? "uid=\(info.pbi_uid) ppid=\(info.pbi_ppid) start=\(info.pbi_start_tvsec)" : "<bsdinfo failed r=\(r) errno \(errno)>"
        var kp = kinfo_proc(); var kl = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        let sr = sysctl(&mib, 4, &kp, &kl, nil, 0)
        let sys = (sr == 0 && kl > 0) ? "sysctl: uid=\(kp.kp_eproc.e_ucred.cr_uid) ppid=\(kp.kp_eproc.e_ppid) start=\(kp.kp_proc.p_starttime.tv_sec)" : "<sysctl failed errno \(errno)>"
        print("  pid \(pid): \(path)\n      bsdinfo: \(bsd)\n      \(sys)")
        let ppid = r == sz ? pid_t(info.pbi_ppid) : (sr == 0 && kl > 0 ? kp.kp_eproc.e_ppid : 0)
        guard ppid > 1 else { break }
        pid = ppid
    }
}

func out(_ s: String) { print(s); fflush(stdout) }
out("uid=\(getuid()) euid=\(geteuid()) SecureEnclave.isAvailable=\(SecureEnclave.isAvailable)")
if CommandLine.arguments.count > 1, let target = pid_t(CommandLine.arguments[1]) {
    out("ancestry of pid \(target) as seen by this uid:")
    walk(target)
}
do {
    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey()
    out("create: ok, blob \(key.dataRepresentation.count) bytes")
    let reloaded = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: key.dataRepresentation)
    let eph = P256.KeyAgreement.PrivateKey()
    let a = try reloaded.sharedSecretFromKeyAgreement(with: eph.publicKey)
    let b = try eph.sharedSecretFromKeyAgreement(with: key.publicKey)
    out("reload+ECDH: \(a == b ? "ok, secrets match" : "MISMATCH")")
    let signer = try SecureEnclave.P256.Signing.PrivateKey()
    let msg = Data("probe".utf8)
    let sig = try signer.signature(for: msg)
    out("sign/verify: \(signer.publicKey.isValidSignature(sig, for: msg) ? "ok" : "FAIL")")
    out("RESULT: PASS")
} catch {
    out("ERROR: \(error)")
    out("RESULT: FAIL")
}
