# SPDX-License-Identifier: Apache-2.0
"""Appraise one attestation from witnessd against the image reference and the device enrollment.

Trust chain checked, in order:
  1. the quote is signed by this device's enrolled attestation key and carries our fresh nonce
  2. the reported PCR values are exactly the quoted ones (digest over PCR 0-9)
  3. firmware PCRs 0-3, 5-7 equal the enrolled baseline (OVMF / BIOS has no build-time reference)
  4. PCR 4 equals the value predicted from ifs.bin (UEFI): the whole IFS, measured by firmware
  5. replaying the event log reproduces quoted PCR 8 (and 9), so the log is authentic
  6. every logged event matches the reference: names the exact file that changed, appeared or vanished
"""
import hashlib
from dataclasses import dataclass, field

from .tpm import (event_digest, extend, parse_certify, parse_public, parse_quote, pcr_policy_digest, signature_valid, TPM_ALG_SHA256,
                  TPMA_OBJECT_FIXEDTPM, TPMA_OBJECT_RESTRICTED, TPMA_OBJECT_SIGN, TPMA_OBJECT_USERWITHAUTH)

AK_ATTRIBUTES = TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_SIGN
FIRMWARE_PCRS = [0, 1, 2, 3, 5, 6, 7]
DEVICE_KEY_PCRS = (0, 2, 4, 5, 7, 8, 9)  # witnessd SEAL_PCR_MASK
DEVICE_KEY_LABEL = b"witness:device-key:"


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""


@dataclass
class Verdict:
    trusted: bool
    checks: list[Check] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)  # named differences, for people
    sealed: str = "unknown"
    sealed_proven: bool = False  # True when the device-key signature, not the agent's word, sets `sealed`

    def to_dict(self) -> dict:
        return {"trusted": self.trusted, "sealed": self.sealed, "sealed_proven": self.sealed_proven,
                "checks": [c.__dict__ for c in self.checks], "findings": self.findings}


def parse_eventlog(lines: list[str]) -> list[dict]:
    events = []
    for line in lines:
        if not line.strip():
            continue
        parts = line.split(" ", 3)
        if len(parts) != 4 or len(parts[1]) != 64:  # a line that is not an event fails closed, never skipped
            raise ValueError(f"event log line is not an event: {line[:80]!r}")
        bytes.fromhex(parts[1])
        events.append({"pcr": int(parts[0]), "sha256": parts[1], "type": parts[2], "path": parts[3]})
    return events


def appraise(attestation: dict, nonce: bytes, reference: dict, enrollment: dict | None,
             enrolling: bool = False) -> Verdict:
    """Without an enrollment the device is NOT TRUSTED, unless enrolling (witness enroll, a known-good boot)."""
    try:
        if not isinstance(attestation, dict):
            raise TypeError(f"expected a JSON object, got {type(attestation).__name__}")
        return _appraise(attestation, nonce, reference, enrollment, enrolling)
    except (ValueError, KeyError, TypeError, AttributeError) as error:  # malformed evidence fails closed with a verdict
        verdict = Verdict(trusted=False, sealed="unknown")
        verdict.checks.append(Check("evidence", False, f"malformed attestation: {error!r}"))
        return verdict


def _appraise(attestation: dict, nonce: bytes, reference: dict, enrollment: dict | None, enrolling: bool) -> Verdict:
    verdict = Verdict(trusted=False, sealed=attestation.get("sealed", "unknown"))
    add = verdict.checks.append

    if "error" in attestation:
        add(Check("agent", False, attestation["error"]))
        return verdict

    key = parse_public(bytes.fromhex(attestation["ak_public"]))
    quote = parse_quote(bytes.fromhex(attestation["quote"]))
    enrolled_key = enrollment and enrollment.get("ak_public")
    if not enrolled_key and not enrolling:
        add(Check("attestation key", False, f"AK {key.fingerprint()} is not enrolled: run witness enroll on a known-good boot"))
        return verdict
    if enrolled_key and enrolled_key != attestation["ak_public"]:
        add(Check("attestation key", False, "key differs from the enrolled key: different TPM or replaced device"))
        return verdict
    if (key.attributes & AK_ATTRIBUTES) != AK_ATTRIBUTES:  # a TPM-resident restricted signing key, else quotes can be forged
        add(Check("attestation key", False, f"AK attributes 0x{key.attributes:08x} lack fixedTPM/restricted/sign"))
        return verdict
    add(Check("attestation key", True, f"AK {key.fingerprint()}" + ("" if enrolled_key else " (enrolling now)")))

    signed = signature_valid(key, quote.raw, bytes.fromhex(attestation["signature"]))
    add(Check("quote signature", signed, "ECDSA P-256 over TPMS_ATTEST"))
    fresh = quote.extra_data == nonce
    add(Check("freshness", fresh, "quote carries this request's nonce" if fresh else "nonce mismatch: replayed quote"))
    if not (signed and fresh):
        return verdict

    pcrs = {int(k): bytes.fromhex(v) for k, v in attestation["pcrs"].items()}
    quoted = quote.selection.get(TPM_ALG_SHA256, [])
    digest = hashlib.sha256(b"".join(pcrs[i] for i in quoted)).digest() if all(i in pcrs for i in quoted) else b""
    consistent = digest == quote.pcr_digest and set(range(10)) <= set(quoted)  # the quote must sign PCR 0-9
    add(Check("PCR values", consistent, f"PCR {quoted[0]}-{quoted[-1]} match the signed digest" if consistent
              else "reported PCRs do not match the quote"))
    if not consistent:
        return verdict

    if "5" in reference["pcr"]:
        ok = pcrs[5].hex() == reference["pcr"]["5"]
        add(Check("boot disk layout (PCR 5)", ok, "GPT partition table is the released disk image's" if ok
                  else "boot disk partition table differs from the release"))
        if not ok:
            verdict.findings.append({"pcr": 5, "kind": "changed", "what": "boot disk GPT partition table"})
    if enrollment and "firmware_pcrs" in enrollment:
        firmware = [i for i in FIRMWARE_PCRS if str(i) not in reference["pcr"]]
        changed = [i for i in firmware if enrollment["firmware_pcrs"].get(str(i)) != pcrs[i].hex()]
        add(Check(f"firmware (PCR {','.join(map(str, firmware))})", not changed,
                  "same firmware and configuration as at enrollment" if not changed
                  else f"firmware state changed in PCR {', '.join(map(str, changed))}"))
        for i in changed:
            verdict.findings.append({"pcr": i, "kind": "firmware", "what": f"PCR {i} differs from enrollment"})

    if "4" in reference["pcr"]:
        ok = pcrs[4].hex() == reference["pcr"]["4"]
        add(Check("boot image (PCR 4)", ok, "IFS is the released ifs.bin (Authenticode, measured by UEFI firmware)"
                  if ok else "the IFS that booted is not the released ifs.bin"))
        if not ok:
            verdict.findings.append({"pcr": 4, "kind": "changed", "what": "IFS boot image (kernel, startup, boot script)",
                                     "expected": reference["ifs_authenticode"], "actual": "unknown (firmware log)"})
    elif enrollment and "pcr4" in enrollment:
        ok = pcrs[4].hex() == enrollment["pcr4"]
        add(Check("boot image (PCR 4)", ok, "same as enrollment (no UEFI reference in this image)"))

    events = parse_eventlog(attestation.get("eventlog", []))
    for pcr in (8, 9):
        replay = bytes(32)
        for event in events:
            if event["pcr"] == pcr:
                replay = extend(replay, event_digest(event["type"], event["path"], event["sha256"]))
        ok = replay == pcrs[pcr]
        add(Check(f"event log (PCR {pcr})", ok, "log replays to the quoted PCR" if ok
                  else "log does not replay to the quoted PCR: log edited or events hidden"))
        if not ok:
            return verdict

    for pcr, label in ((8, "system and /etc (PCR 8)"), (9, "applications (PCR 9)")):
        expected = reference["events"][str(pcr)]
        actual = [e for e in events if e["pcr"] == pcr]
        before = len(verdict.findings)
        by_path = {e["path"]: e for e in expected}
        for event in actual:
            want = by_path.get(event["path"])
            if want is None:
                verdict.findings.append({"pcr": pcr, "kind": "unexpected", "what": event["path"],
                                         "actual": event["sha256"]})
            elif want["sha256"] != event["sha256"]:
                kind = "missing" if event["type"] == "missing" else "changed"
                finding = {"pcr": pcr, "kind": kind, "what": event["path"],
                           "expected": want["sha256"], "actual": event["sha256"]}
                older = [p["release_number"] for p in reference.get("previous_releases", [])
                         if p["files"].get(event["path"]) == event["sha256"]]
                if older:  # exactly an older release's file: a rollback, not an unknown modification
                    finding["older_release"] = older[0]
                verdict.findings.append(finding)
        seen = {e["path"] for e in actual}
        for want in expected:
            if want["path"] not in seen:
                verdict.findings.append({"pcr": pcr, "kind": "not measured", "what": want["path"]})
        ok = pcrs[pcr].hex() == reference["pcr"][str(pcr)] and \
            [e["path"] for e in actual] == [e["path"] for e in expected]
        add(Check(label, ok, f"{len(actual)} measurement(s) match the release" if ok
                  else f"{len(verdict.findings) - before} difference(s) from the release"))

    if enrolling or (enrollment and "device_key" in enrollment):
        _check_device_key(verdict, attestation, nonce, reference, enrollment, pcrs)

    verdict.trusted = all(c.ok for c in verdict.checks)
    return verdict


def _check_device_key(verdict: Verdict, attestation: dict, nonce: bytes, reference: dict,
                      enrollment: dict | None, pcrs: dict[int, bytes]) -> None:
    """The device key is usable only through PolicyPCR over the released state; its signature over our nonce
    proves the TPM released it now. Its authPolicy must be exactly that policy, computed here from the release
    (PCR 4, 5, 8, 9) and the enrolled firmware (PCR 0, 2, 7), so a key re-provisioned on a tampered boot fails."""
    release = reference.get("release")
    name = ("device key (signed release + PCR 0,2,7)" if release
            else f"device key (PCR {','.join(map(str, DEVICE_KEY_PCRS))})")
    device_key = attestation.get("device_key")
    if not isinstance(device_key, dict):
        verdict.checks.append(Check(name, False, "TPM refused to release the device key: "
                                    + str(attestation.get("device_key_error", "not reported"))))
        verdict.sealed = "locked"
        return
    key = parse_public(bytes.fromhex(device_key["public"]))
    firmware = enrollment["firmware_pcrs"] if enrollment else {str(i): pcrs[i].hex() for i in FIRMWARE_PCRS}
    released = {i: bytes.fromhex(reference["pcr"][str(i)] if str(i) in reference["pcr"] else firmware[str(i)])
                for i in DEVICE_KEY_PCRS}
    if release:  # PolicyAuthorize(release key) then PolicyPCR over this device's enrolled firmware PCR 0, 2, 7
        from .release import FIRMWARE_KEY_PCRS, RELEASE_PCRS, approved_policy, device_key_policy
        policy = pcr_policy_digest({i: bytes.fromhex(firmware[str(i)]) for i in FIRMWARE_KEY_PCRS},
                                   device_key_policy(bytes.fromhex(release["release_x"]), bytes.fromhex(release["release_y"])))
        # the key works under any signed release: the one this device booted must be the current one
        approved = release["approved_policy"]
        number = release.get("release_number")  # anti-rollback PolicyNV after PolicyPCR
        reference_consistent = approved == approved_policy(
            {i: bytes.fromhex(reference["pcr"][str(i)]) for i in RELEASE_PCRS}, number).hex()
        signed_for_this_release = approved == approved_policy({i: pcrs[i] for i in RELEASE_PCRS}, number).hex()
    else:
        policy, reference_consistent, signed_for_this_release = pcr_policy_digest(released), True, True
    bound = key.auth_policy == policy and key.attributes & TPMA_OBJECT_FIXEDTPM \
        and not key.attributes & TPMA_OBJECT_USERWITHAUTH
    enrolled = not enrollment or enrollment.get("device_key") in (None, device_key["public"])
    signed = signature_valid(key, DEVICE_KEY_LABEL + nonce, bytes.fromhex(device_key["signature"]))
    # TPM2_Certify by the AK: the key with exactly this public area (name) lives in the same TPM
    certify = bytes.fromhex(device_key.get("certify", ""))
    certified = bool(certify) and parse_certify(certify) == (nonce, key.name) and signature_valid(
        parse_public(bytes.fromhex(attestation["ak_public"])), certify, bytes.fromhex(device_key["certify_signature"]))
    ok = bool(bound and enrolled and signed and certified and reference_consistent and signed_for_this_release)
    # proof failures first: only a key proven to be this TPM's enrolled key can say which release it booted
    verdict.checks.append(Check(name, ok, "TPM released the key bound to the released boot state; it signed our nonce"
                                if ok else "key is not bound to the released state" if not bound
                                else "key differs from the enrolled one: re-provisioned" if not enrolled
                                else "key is not certified by this device's attestation key" if not certified
                                else "signature over our nonce is invalid" if not signed
                                else "reference's signed policy does not match its own PCR values"
                                if not reference_consistent
                                else "device booted another signed release, not the current one"))
    # an older signed release gets the key from the TPM; say so rather than "locked"
    rolled_back = signed and certified and enrolled and bound and reference_consistent and not signed_for_this_release
    verdict.sealed = "unsealed" if ok else "released to an old release" if rolled_back else "locked"
    verdict.sealed_proven = ok or bool(rolled_back)  # proven by the key's own signature and the AK's certify


def enrollment_from(attestation: dict) -> dict:
    """Trust on first use: record the AK and firmware baseline from a boot known to be good."""
    pcrs = attestation["pcrs"]
    return {"ak_public": attestation["ak_public"],
            "firmware_pcrs": {str(i): pcrs[str(i)] for i in FIRMWARE_PCRS},
            "pcr4": pcrs["4"], "device": attestation.get("device", ""),
            **({"device_key": attestation["device_key"]["public"]} if "device_key" in attestation else {})}
