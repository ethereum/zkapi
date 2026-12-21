// A deterministic ustar writer: fixed mode, owner and time, entries in the
// order given, no compression. The same files always give the same archive,
// so its SHA-256 can be recomputed by anyone who holds the transcript.
import { createReadStream, createWriteStream } from "node:fs";
import { stat } from "node:fs/promises";
import { once } from "node:events";

function header(name, size) {
  if (Buffer.byteLength(name) > 100) throw new Error(`tar entry name too long: ${name}`);
  const block = Buffer.alloc(512);
  const octal = (value, length, at) => block.write(value.toString(8).padStart(length - 1, "0") + "\0", at, "latin1");
  block.write(name, 0, "utf8");
  octal(0o644, 8, 100);
  octal(0, 8, 108);
  octal(0, 8, 116);
  octal(size, 12, 124);
  octal(0, 12, 136);
  block.fill(" ", 148, 156);
  block.write("0", 156, "latin1");
  block.write("ustar\0" + "00", 257, "latin1");
  let sum = 0;
  for (const byte of block) sum += byte;
  block.write(sum.toString(8).padStart(6, "0") + "\0 ", 148, "latin1");
  return block;
}

/// Write `entries` (`[{ name, path }]`) to the archive `destination`.
export async function writeTar(destination, entries) {
  const out = createWriteStream(destination);
  const write = async (chunk) => {
    if (!out.write(chunk)) await once(out, "drain");
  };
  for (const { name, path } of entries) {
    const { size } = await stat(path);
    await write(header(name, size));
    for await (const chunk of createReadStream(path)) await write(chunk);
    if (size % 512) await write(Buffer.alloc(512 - (size % 512)));
  }
  await write(Buffer.alloc(1024));
  out.end();
  await once(out, "finish");
}
