// Builds docs/SecureVoice_IEEE_Paper.docx (IEEE conference layout: two columns, Times 10 pt).
//   node docs/build_paper.js        (needs: npm install docx; reads docs/results.json + docs/figures)
const fs = require("fs");
const path = require("path");
const {
  Document, Packer, Paragraph, TextRun, ImageRun, Table, TableRow, TableCell, AlignmentType,
  WidthType, BorderStyle, ShadingType, SectionType, LevelFormat, Footer, PageNumber,
} = require("docx");

const D = __dirname;
const R = JSON.parse(fs.readFileSync(path.join(D, "results.json"), "utf8"));
const FONT = "Times New Roman";
const t = (text, o = {}) => new TextRun({ text, font: FONT, size: o.size || 20, ...o });
const P = (runs, o = {}) => new Paragraph({
  children: typeof runs === "string" ? [t(runs)] : runs,
  alignment: AlignmentType.JUSTIFIED, spacing: { after: 60, line: 228 },
  indent: o.noIndent ? undefined : { firstLine: 202 }, ...o,
});
let secN = 0;
const ROMAN = ["I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX"];
const H1 = (text) => new Paragraph({
  children: [t(`${ROMAN[secN++]}. `, { smallCaps: true }), t(text, { smallCaps: true })],
  alignment: AlignmentType.CENTER, spacing: { before: 160, after: 80 }, keepNext: true,
});
const H2 = (text) => new Paragraph({
  children: [t(text, { italics: true })], spacing: { before: 100, after: 60 }, keepNext: true,
});
const EQ = (runs, n) => new Paragraph({
  children: [...runs, t(`\t(${n})`)], tabStops: [{ type: "right", position: 4980 }],
  alignment: AlignmentType.LEFT, indent: { left: 240 }, spacing: { before: 40, after: 60 },
});
const it = (s) => t(s, { italics: true });
const sub = (s) => t(s, { italics: true, subScript: true });
const sup2 = (s) => t(s, { superScript: true });

function figure(file, w, caption, n) {
  const png = fs.readFileSync(path.join(D, "figures", file));
  const W = png.readUInt32BE(16), H = png.readUInt32BE(20);
  return [
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 80, after: 40 }, keepNext: true,
      children: [new ImageRun({ type: "png", data: png, transformation: { width: w, height: Math.round(w * H / W) },
        altText: { title: caption, description: caption, name: file } })] }),
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 120 },
      children: [t(`Fig. ${n}.  `, { size: 16 }), t(caption, { size: 16 })] }),
  ];
}

const border = { style: BorderStyle.SINGLE, size: 4, color: "000000" };
const none = { style: BorderStyle.NONE, size: 0, color: "FFFFFF" };
function table(caption, n, headers, rows, widths) {
  const total = widths.reduce((a, b) => a + b, 0);
  const cell = (text, w, head, last) => new TableCell({
    width: { size: w, type: WidthType.DXA },
    margins: { top: 30, bottom: 30, left: 60, right: 60 },
    shading: head ? { type: ShadingType.CLEAR, fill: "EDEDED", color: "auto" } : undefined,
    borders: { top: head ? border : none, bottom: head || last ? border : none, left: none, right: none },
    children: [new Paragraph({ keepNext: !last, children: [t(text, { size: 16, bold: head })] })],
  });
  return [
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 120, after: 20 }, keepNext: true,
      children: [t(`TABLE ${ROMAN[n - 1]}`, { size: 16 })] }),
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 60 }, keepNext: true,
      children: [t(caption, { size: 16, smallCaps: true })] }),
    new Table({
      width: { size: total, type: WidthType.DXA }, columnWidths: widths, alignment: AlignmentType.CENTER,
      rows: [new TableRow({ tableHeader: true, children: headers.map((h, i) => cell(h, widths[i], true, false)) }),
        ...rows.map((r, ri) => new TableRow({ cantSplit: true,
          children: r.map((c, i) => cell(c, widths[i], false, ri === rows.length - 1)) }))],
    }),
    new Paragraph({ spacing: { after: 80 }, children: [] }),
  ];
}
const bullet = (runs) => new Paragraph({ numbering: { reference: "b", level: 0 },
  alignment: AlignmentType.JUSTIFIED, spacing: { after: 40, line: 228 },
  children: typeof runs === "string" ? [t(runs)] : runs });

// ------------------------------------------------------------------ numbers
const st = R.statistics, tm = R.timing_ms, bf = R.bruteforce, sz = R.sizes;
const SUP = { "0": "⁰", "1": "¹", "2": "²", "3": "³", "4": "⁴", "5": "⁵", "6": "⁶", "7": "⁷", "8": "⁸", "9": "⁹", "-": "⁻" };
const sup = (n) => String(n).split("").map((c) => SUP[c]).join("");
const sci = (x) => { const [m, e] = x.toExponential(1).split("e"); return `${m} × 10${sup(Number(e))}`; };
const kps = bf.keys_per_second.toLocaleString("en-US");

// ------------------------------------------------------------------ front matter
const front = [
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 160 },
    children: [t("SecureVoice: Intercepting a Real-Time Encrypted Voice Call by Breaking a Deliberately Weak RSA Key from the Middle", { size: 44 })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 0 },
    children: [t("Marwan Ismail", { size: 22 }), t("          "), t("[Partner Name]", { size: 22 })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 0 },
    children: [t("Faculty of Computer Science, October University for Modern Sciences and Arts (MSA), Giza, Egypt", { size: 18, italics: true })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 240 },
    children: [t("[email 1]@msa.edu.eg, [email 2]@msa.edu.eg", { size: 18 })] }),
];

// ------------------------------------------------------------------ body
let fig = 1, tab = 1;
const ent = st.ciphertext.entropy_bits_per_byte.toFixed(4);
const body = [
  new Paragraph({ alignment: AlignmentType.JUSTIFIED, spacing: { after: 80, line: 216 }, children: [
    t("Abstract", { bold: true, italics: true, size: 18 }),
    t("—This paper presents SecureVoice, a Python system in which two laptops hold a real-time voice call over TCP sockets while a third laptop, a man in the middle (MITM), intercepts it. The microphone is captured in 20 ms chunks; each chunk is encrypted with AES-128 in CBC mode, and the AES key is wrapped with a deliberately weak 256-bit textbook RSA key. On a three-device mobile hotspot the MITM discovers the two endpoints automatically by ARP, relays and records the entire stream, then factors the 256-bit modulus—using the yafu general-number-field-sieve tool, or Fermat's method when the primes are close—to recover the private key, unwrap the AES key and reassemble the whole call into audio byte-identical to the original. Passive analysis shows the AES-128 ciphertext is statistically uniform (entropy ", { bold: true, size: 18 }),
    t(`${ent} bits/byte, chi-square below the uniform threshold), so the break comes entirely from the undersized RSA modulus and not from AES. We contrast this breakable build with a secure three-layer baseline (RSA-2048 with OAEP and PSS, AES-256-CBC, and HMAC-SHA256 in encrypt-then-MAC order) that resists the same attacks. Sixty-eight automated tests pass, including a three-node live-call test and the MITM's exact reassembly of the captured call.`, { bold: true, size: 18 }),
  ] }),
  new Paragraph({ alignment: AlignmentType.JUSTIFIED, spacing: { after: 120 }, children: [
    t("Index Terms", { bold: true, italics: true, size: 18 }),
    t("—RSA factorization, Fermat factorization, weak keys, AES, real-time voice, VoIP, man-in-the-middle, cryptanalysis, SRTP, socket programming.", { bold: true, size: 18 }),
  ] }),

  H1("Introduction"),
  P("Real-time voice increasingly travels over shared networks such as campus Wi-Fi and mobile hotspots, where any device on the path can capture or alter packets. A man-in-the-middle (MITM) attacker, positioned between two parties who believe they talk directly, remains one of the best-known threats in network security, and recent surveys show it is still widespread and evolving [1], [2]. Voice-over-IP eavesdropping in particular combines packet sniffing with MITM positioning to expose live conversations [3]. Encryption answers only part of this threat: the strength of a hybrid scheme is governed by its weakest component, and a short or badly generated public key can nullify an otherwise strong symmetric cipher."),
  P("This project deliberately builds that weakest-link scenario to demonstrate it end to end. SecureVoice streams a live call whose audio is protected by AES-128—a strong cipher—but whose AES key is wrapped by a 256-bit RSA key that is far too small to be secure. The pedagogical point is that the attacker never touches AES: it breaks the system by factoring the small RSA modulus, exactly the class of weakness recent work finds in deployed keys [4], [5]. Our contributions are: (i) a real-time encrypted-call protocol that streams the microphone as a sequence of independently encrypted chunks; (ii) a MITM that auto-detects the two endpoints on a hotspot, relays and captures the call, and then factors the weak key to reassemble it; (iii) a secure three-layer baseline provided for direct contrast; and (iv) an evaluation showing the break follows from the key size alone, with 68 automated tests."),
  P("Section II reviews related work. Section III gives the threat model, the real-time protocol, the weak-RSA key wrap and the secure baseline. Section IV describes the attack, Section V the tests, Section VI the limitations, and Section VII concludes."),

  H1("Related Work"),
  P("MITM attacks are surveyed across layers by Fereidouni et al., who catalogue their types, causes and detection and prevention mechanisms in modern IoT and network settings [1]. For voice specifically, a 2025 industry analysis of VoIP encryption protocols—SRTP, ZRTP, DTLS-SRTP and SIP-TLS—details how media streams are protected and where key exchange is the decisive design choice [2], and a 2025 practitioner study of VoIP eavesdropping shows how packet sniffing and MITM positioning expose unprotected or weakly protected calls [3]. A 2025 review of applied cryptography for secure VoIP likewise frames confidentiality, integrity and key management as the core requirements [6]. The de-facto standard for real-time media, SRTP, pairs AES encryption with an HMAC authentication tag and a replay window [10]; our secure baseline follows the same shape."),
  P("The weakness we exploit is studied directly by recent factoring work. Nikzad and Atas analyse RSA failures from improper prime selection, including Fermat's method against primes that are too close and the shared-prime GCD attack, and attribute them to weak entropy in embedded key generation [4]. A 2026 Trail of Bits study recovers hundreds of real \"short-sleeve\" RSA private keys whose bits are biased toward zero [5]. Public factoring records have also advanced sharply: the RSA-250 (829-bit) record of 2020 was followed in 2025 by factorizations well beyond it, underscoring that keys far larger than 256 bits are now within reach of modest clusters [7]. For the symmetric-layer order of our secure baseline we follow Bellare and Namprempre's proof that encrypt-then-MAC preserves both privacy and ciphertext integrity [8]; AES and RSA are specified in [9] and [11]."),

  H1("System Design"),
  H2("A. Threat Model"),
  P("Three devices share one mobile-phone hotspot: Laptop 1 (caller), Laptop 3 (callee) and Laptop 2, the attacker, which sits on the path between them. The attacker can read, delay, drop, modify, reorder, replay and inject any byte and can open its own connections. Because only three devices are present, the MITM can enumerate the other two automatically. The attacker's goal in this build is confidentiality: recover the spoken audio. It does not need to defeat AES—only to factor the public RSA modulus it sees on the wire."),
  H2("B. Real-Time Call Protocol"),
  P(`A call is established once and then streamed. The sender captures the microphone as mono 16-bit PCM at 16 kHz in 20 ms chunks of 320 samples (640 bytes). After a one-time key exchange (Section III-C) it encrypts each chunk independently and sends it in its own length-prefixed AUDIO frame; the receiver decrypts and plays each chunk as it arrives, giving near real-time latency. Both laptops run a listener and a sender in separate threads, so a call is full-duplex. In the three-laptop test both endpoints connect to the MITM, which forwards each to the other (Fig. ${fig}).`),
  ...figure("architecture.png", 330, "Three-laptop topology; the MITM relays and records the live call.", fig++),
  P("Each chunk is encrypted with AES-128-CBC under a fresh random 16-byte IV, so the wire format of one chunk is simply IV ∥ C. There is no per-chunk MAC or sequence number in this breakable build, which is itself a weakness (Section VI); the secure baseline of Section III-D adds them."),
  EQ([it("C"), sub("j"), t(" = AES-128-CBC"), sub("Kaes"), t("(PKCS7("), it("P"), sub("j"), t("), "), it("IV"), sub("j"), t("),   frame"), sub("j"), t(" = "), it("IV"), sub("j"), t(" ∥ "), it("C"), sub("j")], 1),
  H2("C. Weak RSA-256 Key Wrap"),
  P("Before streaming, the receiver generates a fresh textbook RSA keypair with a 256-bit modulus n = p·q and public exponent e = 65537, and sends the public pair (n, e). The sender draws a random 16-byte AES-128 key, wraps it with PKCS#1 v1.5 type-2 padding and transmits the wrapped block:"),
  EQ([it("W"), t(" = ( 0x00 ∥ 0x02 ∥ PS ∥ 0x00 ∥ "), it("K"), sub("aes"), t(" )"), sup2("e"), t("  mod "), it("n")], 2),
  P("A 256-bit modulus (32 bytes) can wrap at most 32 − 11 = 21 bytes under PKCS#1 v1.5, which fits a 16-byte AES-128 key but not a 32-byte AES-256 key; this is why the breakable build uses AES-128. The modulus is deliberately only 256 bits—orders of magnitude below the 2048-bit minimum of modern practice—so that it can be factored on a laptop. An option generates p and q close together so that Fermat's method factors n almost instantly, which lets the self-test and unit tests run without any external tool; the live demo uses ordinary 256-bit primes factored by yafu."),
  H2("D. Secure Three-Layer Baseline"),
  P("For contrast, the same code base retains a secure design in which, per connection, the receiver sends a 16-byte challenge N and the sender transports two independent 256-bit session keys and signs them:"),
  EQ([it("W"), t(" = RSA-OAEP"), sub("pkB"), t("("), it("K"), sub("e"), t(" ∥ "), it("K"), sub("m"), t("),   "), it("S"), t(" = RSA-PSS-Sign"), sub("skA"), t("("), it("W"), t(" ∥ "), it("N"), t(")")], 3),
  EQ([it("C"), t(" = AES-256-CBC"), sub("Ke"), t("("), it("P"), t("),   "), it("T"), t(" = HMAC-SHA256"), sub("Km"), t("("), it("i"), t(" ∥ "), it("IV"), t(" ∥ "), it("C"), t(")")], 4),
  P("Here RSA-2048 with OAEP and PSS gives authenticated key transport, AES-256-CBC gives confidentiality, and HMAC-SHA256 with a sequence number—verified before decryption in encrypt-then-MAC order [8]—gives integrity and replay protection. Table I contrasts the two builds."),
  ...table("Breakable build vs. secure baseline", tab++, ["Property", "Weak build (demo)", "Secure baseline"], [
    ["Key transport", "textbook RSA-256", "RSA-2048 OAEP + PSS"],
    ["Symmetric cipher", "AES-128-CBC", "AES-256-CBC"],
    ["Integrity", "none", "HMAC-SHA256 + seq."],
    ["MITM outcome", "call fully decrypted", "all forgeries rejected"],
  ], [1500, 1750, 1750]),
  H2("E. Implementation"),
  P("SecureVoice is written in Python 3 using socket and threading for networking, the cryptography library for AES and the baseline RSA, a small self-contained module for the textbook weak RSA, and sounddevice for microphone capture and playback. The GUI is built with CustomTkinter and is packaged with PyInstaller into a single executable for Windows, macOS and Linux, so the laptops in the test need no Python installation. A built-in self-test runs a full live call and the MITM's key recovery on the target machine in about 15 s."),

  H1("The Man-in-the-Middle Attack"),
  H2("A. Endpoint Discovery"),
  P("Because the hotspot carries only the three laptops, the MITM finds the other two without being told their addresses: it sends a small UDP datagram to every host in its /24 to populate the ARP cache, reads the cache, and removes its own address and the gateway (the phone). ARP works at layer 2 even when a host's firewall drops ping, which Windows laptops do by default. Discovery only labels the endpoints; the endpoints still connect to the MITM by their own configuration, so nothing here spoofs traffic."),
  H2("B. Passive Analysis"),
  P(`Relaying the call unchanged, the MITM first confirms that the audio itself is well encrypted. The captured AES-128 ciphertext reaches ${ent} of a possible 8 bits/byte of entropy and a chi-square statistic of ${st.ciphertext.chi_square}, below the 5% critical value of 293.25 for 255 degrees of freedom (Fig. ${fig}); it is indistinguishable from uniform random bytes, and CBC with a fresh IV per chunk leaves no repeated blocks. Plain eavesdropping therefore recovers nothing, which sets up the real attack: the weakness is not in AES but in the key that protects it.`),
  ...figure("byte_histograms.png", 330, "Byte histograms: plaintext voice vs. captured AES-128 ciphertext.", fig++),
  H2("C. Breaking the Weak Key"),
  P(`From the wire the MITM has captured the public pair (n, e), the PKCS#1-wrapped AES key W, and every encrypted audio chunk. It factors the 256-bit modulus n = p·q. For ordinary primes it invokes yafu, which runs the general number field sieve; for primes chosen close together it uses Fermat's method, and a Pollard-rho fallback covers small cases without any external tool. Recovering p and q yields the private exponent d = e⁻¹ mod (p−1)(q−1), which unwraps W to the AES-128 key. The MITM then decrypts every captured chunk and concatenates the PCM into a WAV file identical to the audio Laptop 1 sent.`),
  EQ([it("d"), t(" = "), it("e"), sup2("−1"), t(" mod ("), it("p"), t("−1)("), it("q"), t("−1)"), t(",   "), it("K"), sub("aes"), t(" = unwrap("), it("W"), sup2("d"), t(" mod "), it("n"), t(")")], 5),
  P(`A 256-bit modulus falls in seconds to a few minutes on a laptop. This is no longer only a classroom figure: the public factoring record moved from 829 bits (RSA-250, 2020) to well beyond it during 2025 as teams applied large GPU clusters [7], and independent studies keep finding sub-512-bit and poorly generated keys in deployed systems [4], [5]. The brute-force view of Fig. ${fig} reinforces the contrast: attacking the AES key directly is hopeless—at a measured ${kps} keys/s a 2²⁵⁵ search would take about ${sci(bf["years_avg_2^256"])} years—so a rational attacker goes after the 256-bit RSA key instead, exactly as our MITM does.`),
  ...figure("bruteforce.png", 330, "Brute-forcing AES is infeasible; the attack targets the weak RSA key instead.", fig++),
  P("Table II lists the MITM modes. In this integrity-free build the active modes also succeed undetected: with no HMAC, a flipped bit in a chunk is simply played as noise, dropped chunks silence the call, and forged chunks are accepted—consequences the secure baseline prevents."),
  ...table("MITM modes against the live call", tab++, ["Mode", "Kind", "Result"], [
    ["detect", "setup", "auto-finds both laptops by ARP"],
    ["decrypt", "break", "factors n, reassembles the whole call"],
    ["pass / analyze", "passive", "capture; ciphertext looks uniform"],
    ["tamper / inject", "active", "accepted undetected (no HMAC)"],
    ["drop", "active", "call silenced (denial of service)"],
  ], [1200, 1100, 2700]),

  H1("Testing"),
  P(`The test suite (pytest) has 68 cases and all pass. Unit tests cover the three cryptographic layers of the baseline, the cryptanalysis functions, and the weak RSA module (key generation, PKCS#1 wrap/unwrap, serialization, and factoring of both small and close-prime keys). Integration tests use real TCP sockets: one-shot messages in both directions, the baseline's active-attack rejections, and—new in this build—a live-call suite that streams chunks in the full, AES-only and weak-RSA modes, confirms the receiver plays every chunk, and verifies that the MITM relays the call, factors the weak key and reassembles audio byte-identical to the original. A drop-mode test confirms the call is silenced yet still captured. The built-in self-test reproduces the three-node topology on one machine, runs a full live call, and performs the MITM key recovery; it reports 17/17 checks passing, including "live call: receiver plays every streamed chunk" and "MITM reassembles the whole call from captured chunks."`),
  ...table("Test suites (all passing)", tab++, ["Suite", "Cases", "Focus"], [
    ["Crypto layers (unit)", "18", "RSA/AES/HMAC, encrypt-then-MAC"],
    ["Cryptanalysis (unit)", "9", "entropy, chi-square, brute force"],
    ["Weak RSA (unit)", "8", "keygen, wrap, factoring"],
    ["AES-only mode", "8", "delivery; no integrity"],
    ["2-node network", "9", "sockets, both directions"],
    ["3-node MITM", "11", "relay + every attack"],
    ["Live call (stream)", "5", "streamed call + MITM reassembly"],
  ], [1900, 700, 2400]),
  P("The final user acceptance test runs on three laptops on one hotspot: a live call in both directions through the MITM, auto-detection of the endpoints, and the MITM decrypting and replaying the captured call. Its observed results are recorded with the demo."),

  H1("Limitations"),
  bullet("Insecure by design: the 256-bit RSA key and the absence of per-chunk integrity are deliberate, to make the attack demonstrable; the build must never be used for real calls."),
  bullet("No integrity in the demo build: without an HMAC, tampering, injection and dropping are not detected. The secure baseline (RSA-2048, AES-256, HMAC) fixes exactly these."),
  bullet("Transport: audio is streamed over TCP for a cooperative MITM relay; a production real-time system would use UDP/SRTP, trading reliability for lower latency."),
  bullet("Metadata leaks: chunk timing, call length and the endpoints' addresses remain visible even when the audio is strongly encrypted."),
  bullet("Discovery assumes a small, known hotspot of three devices; on a larger network the endpoints would be identified by configuration rather than enumeration."),

  H1("Conclusion and Future Work"),
  P("SecureVoice demonstrates, end to end, that a strong symmetric cipher is only as safe as the key that delivers it: a live AES-128 call is fully recovered by a man in the middle who simply factors a 256-bit RSA modulus, while the same call under the secure three-layer baseline resists every passive and active attack. The lesson is concrete and current—recent work keeps finding small or badly generated RSA keys in the wild, and factoring records continue to climb. Future work: move the secure baseline onto the live-call path, add ECDHE key agreement for forward secrecy, adopt AES-GCM authenticated encryption, and stream over UDP in the style of SRTP [10]."),

  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 160, after: 80 }, keepNext: true,
    children: [t("Acknowledgment", { smallCaps: true })] }),
  P("The authors thank the CS 401 Computer Security instructors at MSA University for the project brief and network setup guidance."),

  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 160, after: 80 }, keepNext: true,
    children: [t("References", { smallCaps: true })] }),
  ...[
    "H. Fereidouni, O. Fadeitcheva, and M. Zalai, \"IoT and man-in-the-middle attacks,\" Security and Privacy, vol. 8, no. 2, 2025, doi: 10.1002/spy2.70016.",
    "ClearlyIP, \"VoIP encryption protocols: SRTP, ZRTP, DTLS-SRTP, SIP-TLS explained,\" Tech. Rep., Feb. 2025. [Online]. Available: https://go.clearlyip.com/articles/voip-encryption-protocols-overview",
    "Enable Security, \"VoIP eavesdropping: How it works, threats and defense tactics,\" Oct. 2025. [Online]. Available: https://www.enablesecurity.com/",
    "M. Nikzad and K. Atas, \"When RSA fails: Exploiting prime selection vulnerabilities in public key cryptography,\" arXiv:2512.22720, Dec. 2025.",
    "Trail of Bits, \"Factoring 'short-sleeve' RSA keys with polynomials,\" Jun. 2026. [Online]. Available: https://blog.trailofbits.com/",
    "Dept. of Computer Science, Manipal Academy of Higher Education, \"Analysis of applied cryptography for secure VoIP communications,\" in Proc. Int. Conf., Springer, 2025.",
    "Wikipedia contributors, \"Integer factorization records,\" 2025. [Online]. Available: https://en.wikipedia.org/wiki/Integer_factorization_records",
    "M. Bellare and C. Namprempre, \"Authenticated encryption: Relations among notions and analysis of the generic composition paradigm,\" in Proc. ASIACRYPT 2000, LNCS 1976. Berlin, Germany: Springer, 2000, pp. 531–545.",
    "National Institute of Standards and Technology, \"Advanced Encryption Standard (AES),\" FIPS PUB 197, Nov. 2001.",
    "M. Baugher, D. McGrew, M. Naslund, E. Carrara, and K. Norrman, \"The Secure Real-time Transport Protocol (SRTP),\" RFC 3711, IETF, Mar. 2004.",
    "K. Moriarty, B. Kaliski, J. Jonsson, and A. Rusch, \"PKCS #1: RSA cryptography specifications version 2.2,\" RFC 8017, IETF, Nov. 2016.",
  ].map((r, i) => new Paragraph({ alignment: AlignmentType.JUSTIFIED, spacing: { after: 30, line: 200 },
    indent: { left: 360, hanging: 360 }, tabStops: [{ type: "left", position: 360 }],
    children: [t(`[${i + 1}]\t${r}`, { size: 16 })] })),
];

const margins = { top: 1080, bottom: 1440, left: 1022, right: 1022 };
const page = { size: { width: 12240, height: 15840 }, margin: margins };
const doc = new Document({
  creator: "Marwan Ismail", title: "SecureVoice IEEE paper",
  styles: { default: { document: { run: { font: FONT, size: 20 } } } },
  numbering: { config: [{ reference: "b", levels: [{ level: 0, format: LevelFormat.BULLET, text: "•",
    alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 360, hanging: 200 } } } }] }] },
  sections: [
    { properties: { page }, children: front },
    { properties: { page, type: SectionType.CONTINUOUS, column: { count: 2, space: 360 } },
      footers: { default: new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER,
        children: [new TextRun({ children: [PageNumber.CURRENT], font: FONT, size: 16 })] })] }) },
      children: body },
  ],
});
Packer.toBuffer(doc).then((b) => {
  fs.writeFileSync(path.join(D, "SecureVoice_IEEE_Paper.docx"), b);
  console.log("wrote docs/SecureVoice_IEEE_Paper.docx");
});
