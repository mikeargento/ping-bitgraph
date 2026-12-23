// node published.mjs PACKAGE FOLDER PCR0: BitGraph's published checker over the receipts TestPublishedChecker made.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const [pkg, dir, pcr0] = process.argv.slice(2);
const { verifyAttested, chainLinkMatches } = await import(pathToFileURL(join(pkg, "dist/index.js")));
const read = (name) => readFileSync(join(dir, name));
const files = [0, 1, 2].map((i) => read(`${i}.json`));
const proofs = files.map((_, i) => JSON.parse(read(`${i}.json.bitgraph.json`)));
const known = { pcr0: [pcr0], rootDer: new Uint8Array(read("root.der")) };
const flip = (s) => { const b = Buffer.from(s, "base64"); b[0] ^= 1; return b.toString("base64"); };

let failed = false;
const say = (what, ok, detail) => { console.log(`${ok ? "ok  " : "FAIL"} ${what}${detail ? `: ${detail}` : ""}`); failed ||= !ok; };
const check = async (what, want, i, options, edit = () => {}, bytes = files[i]) => {
  const proof = structuredClone(proofs[i]);
  edit(proof);
  const r = await verifyAttested({ proof, bytes: new Uint8Array(bytes), ...options });
  say(what, r.valid === want, r.reason ?? "accepted");
};
for (const i of [0, 1, 2]) await check(`receipt ${i}, the image accepted`, true, i, known);
await check("the image not accepted", false, 0, { rootDer: known.rootDer });
await check("test hardware against the AWS root", false, 0, { pcr0: [pcr0] });
await check("another test's file", false, 0, known, undefined, files[2]);
await check("one byte of the file changed", false, 0, known, undefined, Buffer.concat([files[0].subarray(0, -1), Buffer.from("]")]));
await check("a bit of the TOT's Ed25519 signature", false, 0, known, (p) => { p.slotAllocation.signatureB64 = flip(p.slotAllocation.signatureB64); });
await check("a bit of the TOT's ML-DSA-87 signature", false, 0, known, (p) => { p.slotAllocation.mldsaSignatureB64 = flip(p.slotAllocation.mldsaSignatureB64); });
await check("a bit of the receipt's ML-DSA-87 signature", false, 0, known, (p) => { p.signer.mldsaSignatureB64 = flip(p.signer.mldsaSignatureB64); });
await check("the count moved", false, 0, known, (p) => { p.commit.counter = "4"; });
say("each names the one before it", proofs.slice(1).every((p, i) => chainLinkMatches(p.commit.prevB64, proofs[i])));
process.exit(failed ? 1 : 0);
