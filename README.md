# Operation FlashHole: Lazarus and ML-KEM-1024 in the Payload Delivery Chain

This repository documents how the Lazarus Group used ML-KEM-1024 in Operation FlashHole. The analysis is based primarily on Kaspersky's Securelist report and is limited to what that reporting establishes. Where the public record is incomplete, the text says so instead of filling the gap with speculation.

The short version is this: Lazarus did not replace its entire toolchain with post-quantum cryptography. It inserted ML-KEM-1024 into one specific stage, the delivery of the Cubridge payload to LPEClient. The C2 channel still relied on conventional cryptography and living-off-the-land infrastructure. The post-quantum layer protected the payload while it was in transit and made retrospective decryption of that stage dependent on breaking ML-KEM rather than on stealing a classical key.

## Scope and evidence standard

The primary source is Kaspersky's report "Operation FlashHole: Lazarus breaks security, defies control" by Sojun Ryu, published on Securelist on 21 October 2026. Kaspersky performed first-party incident response and malware analysis, so its report is treated here as vendor primary research rather than independent academic verification.

Secondary reporting from BleepingComputer, Techzine, The Hacker News, SC Media, and Shattered was reviewed for corroboration and for details that Kaspersky summarized. Two URLs supplied for this research, quantumnet.org.in and cybermonit.com, returned no usable article body when accessed, so they are not used as sources.

The technical claims below are separated into three groups:

- Directly reported by Kaspersky.
- Reported by Kaspersky and consistent with public standards or well-known algorithms.
- Assessed here from the reported facts, with the reasoning stated.

No malware sample, unpacked payload, or command-and-control server was independently analyzed for this write-up. Protocol behavior is therefore described at the level of the published analysis.

## Campaign context

Kaspersky names the campaign Operation FlashHole. It is the latest wave in the broader CascadeHole activity set, which uses South Korean software as an entry point for malware aimed at South Korean organizations.

The earliest evidence in the report dates to July 2025. Kaspersky identified at least three affected organizations in South Korea, in the software, construction, and wired communication equipment manufacturing sectors. The report states that the true number is likely higher and that the target set has expanded beyond the sectors affected by the earlier Operation SyncHole.

The report attributes the activity to Lazarus with medium-to-high confidence. The attribution rests on the initial access pattern, the target set, the multi-stage chain, the reuse of LPEClient, and historical links to the Dream Job campaign. The malware families TechHub, Cubridge, and TouchShift previously appeared in Dream Job reporting, where they were also tracked as CLOUDBURST or NickelLoader, SIDESHOW or LightlessCan, and related tooling.

## Initial access and loader chain

Kaspersky could not determine the exact event that triggered every infection. The report describes spear-phishing messages that led targets to fabricated but plausible websites hosted on GitHub Pages. One site presented the résumé of a senior network appliance developer. Another presented an interior design portfolio. The first site was aimed at a wired communication equipment manufacturer; the second at a construction-sector target.

The sites loaded external JavaScript from compromised or attacker-controlled domains. Kaspersky lists `javadevhouse.co[.]kr` for the résumé site and `pythonapischool[.]com` for the interior design site. The report assesses with medium-to-high confidence that the targets received phishing emails containing links to these sites.

Visiting the site was assessed to initiate an infection process involving INISAFE CrossWeb EX V3 version 3.4.1.2. CrossWeb EX is a financial security product that many South Korean users need for banking and government sites. Kaspersky states that the exact method by which CrossWeb EX was abused remains unclear. What the report does establish is that the legitimate Windows binary `fsquirt.exe` was executed under the CrossWeb EX process and injected with shellcode containing a malicious DLL, which was the first TechHub stage.

The chain after initial execution was designed to keep most of the malware in memory:

- TechHub ran as a downloader and used the GitHub API with a Personal Access Token. It created an issue, retrieved an RSA public key from a repository, generated a 16-byte XOR key, encrypted that key with RSA, and exchanged files whose names carried a direction prefix, an identifier, and the random key. File contents were encrypted with AES using a hard-coded or updated IV.
- TechHub deployed TouchHub. TouchHub used DLL side-loading under the name `mscoree.dll` to launch TouchShift.
- TouchShift led to an in-memory execution of a second TechHub instance.
- The second TechHub deployed ClientHub and LPEClient instead of executing Cubridge directly.
- ClientHub relayed LPEClient traffic to the C2 server. Depending on the version, ClientHub used HTTP(S) or the Dropbox API.
- LPEClient used the ML-KEM-1024 exchange described below to receive Cubridge, then reflectively loaded it in memory.

Only minimal traces of these components were written to disk. Kaspersky assesses that the indirect chain was intended to redeploy Cubridge after persistence had been established, because Cubridge is the most capable orchestrator in the toolkit.

## The ML-KEM-1024 delivery protocol

The post-quantum exchange sits between LPEClient and the C2 server, with ClientHub acting as a relay. The report describes four phases.

### Phase 1: Collection and the 1,568-byte value

LPEClient collected host and security information, including the computer name, memory status, CPU details, operating system details, the Windows build revision, firmware tables, antivirus product names, domain and user names, the integrity level of the current process, Kernel VA Shadow status, and Shadow Stack status.

It also generated a 32-byte unique identifier using HighwayHash and an XOR operation with the current system time. The collected data was compressed with XPRESS Huffman at maximum compression, concatenated with the message identifier `0xF07D6B34`, encrypted with GOST, and sent to ClientHub over a shared buffer. The GOST key was randomly generated by a proprietary key-generation routine and prepended to the encrypted message.

The collection phase also produced a random 1,568-byte value. That length is not arbitrary: 1,568 bytes is the ML-KEM-1024 public-key size in FIPS 203. The report states that the SHA-256 hash of this value was later used as an AES-CBC-256 key.

### Phase 2: Key exchange

LPEClient sent the message identifier `0xA39CF278` together with the unique identifier. The C2 response was decrypted with AES-CBC-256 using the SHA-256 hash of the earlier 1,568-byte random value as the key.

The decrypted response contained four consecutive 1,568-byte blocks. Each block was an ML-KEM-1024 public key. The report does not describe a length field, a key identifier, or a transcript binding around these blocks. It states only that the response yielded four blocks of that size.

### Phase 3: Encapsulation and return

LPEClient encapsulated once against each of the four public keys. This produced four ML-KEM-1024 ciphertexts and four 32-byte shared secrets. It encrypted the four ciphertexts with GOST and sent them to the C2 server through ClientHub with the message identifier `0xEF8C0D51` and the associated identifier.

At this point the malware had four shared secrets that the C2 server could reproduce by decapsulating the four ciphertexts with the corresponding private keys. The public keys themselves had arrived over a channel protected by AES-CBC-256 and a key derived from a value that LPEClient had generated earlier, not over an independently authenticated post-quantum channel.

### Phase 4: Threefish payload delivery

The response to `0xEF8C0D51` was decrypted with Threefish using a 128-byte key. Kaspersky states that the key was composed of the four distinct shared secrets, which is consistent with the arithmetic: four ML-KEM-1024 shared secrets are 4 × 32 = 128 bytes, and Threefish-1024 uses a 128-byte key.

The Threefish tweak was derived by XORing the unique identifier with `165` (`0xA5`). The first four bytes of the decrypted message specified the parameter length. The parameter bytes followed, and the payload came after them. LPEClient required the payload to be larger than 4 KB and to begin with `MZ`, the DOS executable header. It then loaded the payload reflectively in memory.

The report does not state which Threefish block size or mode was used beyond the 128-byte key. Threefish-1024 has a 128-byte block, but the text does not confirm the block size, the mode of operation, or how the 32-byte identifier was reduced to the 128-bit Threefish tweak. Those details remain unknown from the public reporting.

Before loading the payload, LPEClient took steps to interfere with user-mode security instrumentation. It used `HeapPageAllocator::ProtectPages` in `jscript9.dll` to change page protection on the `MD4Update` function, overwrote the start of that function with a syscall stub, and used the stub to disable a user-mode syscall hook. This is separate from the cryptographic delivery and is a reminder that the payload protection must be evaluated together with the loader's anti-analysis behavior.

After a successful load, LPEClient sent the message identifier `0xCB790A25` to the C2 server. The final payload identified by Kaspersky was Cubridge.

## Why four ML-KEM keys

The report does not explain why the operator used four independent ML-KEM-1024 encapsulations instead of one. The most direct technical explanation is key size: the four shared secrets concatenate to exactly 128 bytes, the key size of Threefish-1024. One ML-KEM-1024 shared secret is only 32 bytes, so four encapsulations are the natural way to fill a 128-byte Threefish key without introducing a separate key-derivation step.

That explanation is an assessment, not a statement from Kaspersky. Other explanations are possible, including per-key redundancy, domain separation that the report did not describe, or an implementation constraint in the malware. The public report does not contain the code or the full message format needed to decide between them.

The use of four keys also means that the C2 server had to hold or derive four private keys for the same victim session. The report does not describe how those keys were generated, stored, rotated, or bound to a victim. It also does not describe whether the four encapsulations were independent or whether any of them was used for confirmation.

## Cryptographic observations

ML-KEM-1024 is the highest-security parameter set in FIPS 203. It has a 1,568-byte encapsulation key, a 1,568-byte ciphertext, a 3,168-byte decapsulation key, and a 32-byte shared secret. Its security category is 5. The 1,568-byte blocks in the report match the encapsulation-key size exactly, which supports the identification.

ML-KEM is a key encapsulation mechanism, not a general-purpose cipher. It produces a shared secret that must be combined with a symmetric cipher and a key-derivation function. Kaspersky reports that Lazarus used the four shared secrets directly as a Threefish key. The report does not describe a KDF, a salt, a transcript hash, or an authentication tag around the Threefish message. If those elements were absent, the construction would rely on Threefish's own diffusion and on the integrity of the surrounding protocol rather than on a modern AEAD construction.

The surrounding algorithms are a mix of standards and older designs:

- GOST, which Kaspersky also calls Magma, protected the LPEClient messages that carried the ML-KEM ciphertexts. Magma is the 64-bit block cipher standardized in GOST R 34.12-2015. The report describes a GOST key that was generated by a proprietary routine and prepended to the message.
- AES-CBC-256 protected the C2 response that delivered the four ML-KEM public keys. The key was the SHA-256 hash of a 1,568-byte value generated earlier by LPEClient. CBC provides confidentiality but not integrity on its own; the report does not describe a MAC or an authenticated mode for this message.
- Threefish-1024 protected the final payload. Threefish is a tweakable block cipher, but the report does not describe the mode, the block size, or an authentication tag.

The post-quantum protection is therefore narrower than a headline reading might suggest. ML-KEM protects the confidentiality of the shared secrets that feed the Threefish key. It does not protect the initial access, the loader chain, the C2 infrastructure, or the messages before and after the KEM exchange. An attacker who obtained the Threefish key or the decrypted payload at runtime would not need to break ML-KEM. An attacker who recorded the ML-KEM ciphertexts and later obtained the four private keys could reproduce the shared secrets; the scheme does not provide forward secrecy against compromise of those keys.

The design does provide a real harvest-now-decrypt-later benefit for the payload stage. An adversary who records the four ciphertexts today and expects to have a cryptographically relevant quantum computer later cannot recover the shared secrets from the recorded traffic alone, provided the four ML-KEM private keys remain secret and the implementation is sound. That is the property the operator appears to have wanted: the payload should remain unreadable even if the recorded relay traffic is retained.

Kaspersky's report notes that the group adopted post-quantum cryptography faster than many legitimate security products. That observation should not be read as evidence that the group has a quantum computer or that it has broken classical cryptography. The report presents no such evidence. The scheme is defensive from the operator's perspective: it protects delivered payloads against future decryption.

## Detection opportunities

The strongest network indicator described in the report is structural rather than byte-specific: four consecutive 1,568-byte blocks in a C2 response, followed later by four GOST-encrypted ML-KEM ciphertexts. A 1,568-byte block is also the size of an ML-KEM-1024 public key, so repeated blocks of that size in an HTTPS or Dropbox-relayed response deserve inspection.

Other observable elements include:

- LPEClient message identifiers `0xF07D6B34`, `0xA39CF278`, `0xEF8C0D51`, and `0xCB790A25`.
- A 32-byte HighwayHash-derived identifier XORed with the current system time.
- XPRESS Huffman compression at maximum setting before GOST encryption.
- GOST/Magma constants or code patterns in memory, including the GOST S-boxes and key schedule.
- Threefish constants and a 128-byte key schedule in memory.
- The ClientHub shared-buffer relay rather than a direct LPEClient C2 connection.
- ClientHub `body_type` values 16 and 17.
- `fsquirt.exe` executing under `INISAFECrossWebEXSvc.exe` and carrying injected shellcode.
- DLL side-loading of `mscoree.dll` from paths such as `C:\ProgramData\RasConv\`, `C:\ProgramData\Apple\`, `C:\ProgramData\ssh\`, `C:\ProgramData\Dell\`, `C:\Windows\System32\RasConv\`, and `C:\Windows\System32\DrvConh\`.
- Files such as `C:\ProgramData\Package.txt`, `C:\ProgramData\desktops.ini`, `ActivationStore.dat`, and `C:\Program Files\Common Files\System\msadc\msadc.inc`.
- GitHub API issue and file-exchange behavior consistent with TechHub, including repositories that look like ordinary projects and issue bodies that change from `hel` to `hey`.

Because the payload is encrypted end to end with ML-KEM-derived key material, network content inspection of the final stage is not a reliable detection strategy. Endpoint telemetry, memory scanning, DLL load monitoring, process ancestry, and behavioral detection around reflective loading matter more than trying to decrypt the payload in transit.

Kaspersky lists the following file hashes for TouchShift, all named `mscoree.dll`:

- `ec84d6cb2ae7974767aedac246b50a3e`
- `a28cba214058fcae2883d8cffc883abd`
- `c105d6b16f544582772de0159f24c00a`
- `2f8475a90a25624ed02f1d18d4e6d65d`
- `676fabe30a28b53925fba98e34b35986`
- `b4a7eff35f048f06fb0a2d7631f23a7d`

The ClientHub loader hash is `ff07641dc56914dd90ee0bd7404d7ad7` and the file name is `liblzma.dll`.

The report also lists C2 domains including `javadevhouse.co[.]kr`, `pythonapischool[.]com`, `cubedesign[.]co[.]kr`, `fp-news[.]co[.]kr`, `k-wbc[.]co[.]kr`, `rcsh[.]co[.]kr`, and `www.ksog[.]org`. These are indicators from a specific reporting period and should be handled as historical, not as a current blocklist.

## Defensive implications

The campaign reinforces a point that applies to both offense and defense: post-quantum cryptography changes the confidentiality lifetime of captured traffic, not the rest of the intrusion lifecycle. Defenders should not assume that a post-quantum payload layer implies a post-quantum C2 layer or a post-quantum initial access vector.

Practical priorities are:

- Remove or tightly constrain mandatory financial security software that exposes a broad local attack surface, and monitor its child processes.
- Detect DLL side-loading by path and signature, especially `mscoree.dll` loaded from writable or unusual directories.
- Monitor `fsquirt.exe`, `jscript9.dll` page-protection changes, and writes to the prologue of exported functions.
- Treat GitHub repositories and issues as a potential C2 channel, including API traffic with Personal Access Tokens and issue bodies that change after collection.
- Inspect Dropbox API traffic for relay behavior that does not match normal user activity.
- Use memory scanning and behavioral rules for reflective loading, rather than relying on file-based detection.
- Retain network metadata and encrypted payloads for future analysis, but do not assume that retention alone will allow decryption.

## Implications for software protection

The Lazarus case is a useful design study because it shows both the value and the limits of ML-KEM in a protection scheme.

ML-KEM solves one problem well: establishing a shared secret with a recipient whose public key is known, in a way that resists future quantum decryption. It does not encrypt arbitrary data by itself, and it does not authenticate the surrounding protocol. A software-protection design still needs an authenticated encryption layer, a key-derivation step that binds the KEM output to the message context, a clear key lifecycle, and a plan for what happens when the endpoint is compromised.

The weakest part of any such design is usually key custody, not the KEM. If the decryption key is embedded in the binary, an analyst who can run or unpack the binary can eventually recover it. ML-KEM raises the cost of recovering a recorded session, but it does not make a locally present key disappear. Server-side unwrapping, hardware-backed keys, per-device keys, and short-lived licenses are therefore more important than the choice of KEM parameter set.

A sound construction for software protection should:

- Use ML-KEM-1024 only as a KEM, with a FIPS 203 validated implementation.
- Derive symmetric keys with a standard KDF such as HKDF-SHA-256, using the KEM ciphertext and a protocol transcript as context.
- Use an AEAD such as ChaCha20-Poly1305 or AES-256-GCM, not a bare block cipher.
- Bind version, algorithm identifiers, recipient identity, and message length into the authenticated data.
- Separate keys by purpose and direction, and use monotonic sequence numbers for replay protection.
- Zeroize secrets, compare authentication tags in constant time, and reject malformed keys and ciphertexts before use.
- Treat the endpoint as hostile and design key provisioning accordingly.

The companion library at https://github.com/BinaryHardening/LZRC-MLKEM applies those rules in C++23. It wraps a FIPS 203 ML-KEM-1024 core, adds HKDF-SHA-256 and ChaCha20-Poly1305, and exposes envelope encryption, a mutually keyed session protocol, protected strings, and chunked payload sealing. Prebuilt releases are available at https://github.com/BinaryHardening/LZRC-MLKEM/releases. The library is a defensive engineering response to the technique, not a reproduction of the Lazarus tooling.

## Reference C++23 usage example

The `examples/` directory contains a complete C++23 program (`examples/software_protection_demo.cpp`) that links against `BinaryHardening/LZRC-MLKEM` (https://github.com/BinaryHardening/LZRC-MLKEM) and demonstrates all four protection surfaces:

- Generating an ML-KEM-1024 key pair and computing its SHA-256 public-key fingerprint.
- Sealing a sensitive string at build time (`protect_string` and `protect_string_as_cpp_source`), recovering it at runtime (`ProtectedString::open`), and verifying that a mismatched label is rejected.
- Encrypting configuration data in an authenticated envelope (`seal_envelope` and `open_envelope`) bound to associated data, and verifying that ciphertext tampering fails authentication.
- Sealing and recovering a multi-chunk binary payload (`seal_payload` and `open_payload`).
- Establishing a bidirectional post-quantum communication session (`SessionFactory::initiate`, `SessionFactory::accept`, `Session::finish`, `send_text`, and `receive`) and verifying that replayed records are rejected.

### Cloning and building the example

Clone both repositories side by side:

```sh
git clone https://github.com/BinaryHardening/LZRC-MLKEM.git
git clone https://github.com/x86byte/LZRC-MLKEM-Delivery.git
```

Configure, build, and run on Linux or macOS:

```sh
cd LZRC-MLKEM-Delivery
cmake -S examples -B examples/build -DLZRC_MLKEM_DIR=../LZRC-MLKEM -DCMAKE_BUILD_TYPE=Release
cmake --build examples/build --config Release
./examples/build/software_protection_demo
```

Configure, build, and run on Windows (PowerShell with Visual Studio 2022 / MSVC C++23):

```powershell
cd LZRC-MLKEM-Delivery
cmake -S examples -B examples/build -DLZRC_MLKEM_DIR=..\LZRC-MLKEM -DCMAKE_BUILD_TYPE=Release
cmake --build examples/build --config Release
.\examples\build\Release\software_protection_demo.exe
```

If you installed `BinaryHardening/LZRC-MLKEM` from a release package or via `cmake --install`, omit `-DLZRC_MLKEM_DIR` and pass `-DCMAKE_PREFIX_PATH=/path/to/lzrc-mlkem-install` instead.

## Open questions

The public reporting leaves several technical questions unanswered:

- How was CrossWeb EX actually abused? Kaspersky states that the exact method remains unclear.
- How were the four ML-KEM private keys generated, stored, and selected for a victim?
- Did the implementation bind the four encapsulations to a transcript, a victim identifier, or the eventual Threefish message? The report does not say.
- Which Threefish block size and mode were used, and how was the 32-byte identifier reduced to the 128-bit tweak?
- Was the Threefish message authenticated in any way, or did it rely on the surrounding protocol?
- How was the AES-CBC-256 IV for the public-key response derived or transmitted?
- Was the GOST key-generation routine the same across samples, and was it cryptographically sound?
- How many organizations were actually affected? Kaspersky confirms a minimum of three and assesses that the real number is larger.
- Was the suspected AI-generated résumé image produced with AI, or is that only an assessment based on visual artifacts and missing EXIF data? Kaspersky presents it as a suspicion, not a confirmed fact.

These gaps do not undermine the central finding. The four 1,568-byte blocks, the four shared secrets, and the 128-byte Threefish key form a coherent ML-KEM-1024 delivery design. The gaps matter because they separate what is known from what is inferred, and because a defender should not build detection logic on details that the public record does not support.

## References

- Kaspersky Securelist, "Operation FlashHole: Lazarus breaks security, defies control," Sojun Ryu, 21 October 2026. https://securelist.com/lazarus-operation-flashhole/121541/
- BleepingComputer, "Lazarus hackers use post-quantum cryptography for malware delivery." https://www.bleepingcomputer.com/news/security/lazarus-hackers-use-post-quantum-cryptography-for-malware-delivery/
- Techzine, "Lazarus hides malware using post-quantum cryptography." https://www.techzine.eu/news/security/145189/lazarus-hides-malware-using-post-quantum-cryptography/
- The Hacker News, "Lazarus abuses South Korean security software to deploy post-quantum encrypted malware." https://thehackernews.com/2026/10/lazarus-abuses-south-korean-security.html
- SC Media, "Lazarus Group adopts post-quantum encryption in new cyberattacks." https://www.scworld.com/brief/lazarus-group-adopts-post-quantum-encryption-in-new-cyberattacks
- Shattered, "Lazarus Operation FlashHole: ML-KEM-1024 post-quantum malware." https://shattered.io/lazarus-operation-flashhole-ml-kem-1024-post-quantum-malware-2026/
- NIST, FIPS 203, "Module-Lattice-Based Key-Encapsulation Mechanism Standard," August 2024. https://csrc.nist.gov/pubs/fips/203/final
- Kaspersky Securelist, "Operation SyncHole: watering-hole attacks by Lazarus." https://securelist.com/operation-synchole-watering-hole-attacks-by-lazarus/116326/
- Check Point Research, "Shattering the dream: when a job offer becomes a zero-day attack." https://research.checkpoint.com/2026/shattering-the-dream-when-a-job-offer-becomes-a-zero-day-attack/

## Disclaimer

This document is defensive research. It does not contain exploit code, malware, or instructions for reproducing the campaign. Indicators are included for detection and historical context. The analysis reflects the public reporting available on 3 December 2026 and may change if new technical evidence is published.
