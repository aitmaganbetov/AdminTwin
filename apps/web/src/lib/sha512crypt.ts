// SHA-512 crypt ($6$, U. Drepper, rounds=5000 по умолчанию) — хэш пароля cloud-init считается в браузере,
// чтобы открытый пароль не попал в ChangeRequest, журнал аудита и evidence. Proxmox принимает такой хэш
// в cipassword как есть, cloud-init записывает его в /etc/shadow.

const ITOA64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

async function sha512(...parts: Uint8Array[]): Promise<Uint8Array> {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const buf = new Uint8Array(len);
  let o = 0;
  for (const p of parts) {
    buf.set(p, o);
    o += p.length;
  }
  return new Uint8Array(await globalThis.crypto.subtle.digest("SHA-512", buf));
}

/** Повтор блока до длины n байт. */
function stretch(block: Uint8Array, n: number): Uint8Array {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = block[i % block.length]!;
  return out;
}

function repeat(b: Uint8Array, times: number): Uint8Array {
  const out = new Uint8Array(b.length * times);
  for (let i = 0; i < times; i++) out.set(b, i * b.length);
  return out;
}

const ORDER: [number, number, number][] = [
  [0, 21, 42], [22, 43, 1], [44, 2, 23], [3, 24, 45], [25, 46, 4], [47, 5, 26], [6, 27, 48],
  [28, 49, 7], [50, 8, 29], [9, 30, 51], [31, 52, 10], [53, 11, 32], [12, 33, 54], [34, 55, 13],
  [56, 14, 35], [15, 36, 57], [37, 58, 16], [59, 17, 38], [18, 39, 60], [40, 61, 19], [62, 20, 41],
];

function encode(c: Uint8Array): string {
  let out = "";
  const put = (w: number, n: number) => {
    for (let i = 0; i < n; i++) {
      out += ITOA64[w & 0x3f];
      w >>= 6;
    }
  };
  for (const [a, b, d] of ORDER) put((c[a]! << 16) | (c[b]! << 8) | c[d]!, 4);
  put(c[63]!, 2);
  return out;
}

/** Случайная соль из 16 символов алфавита crypt. */
export function randomSalt(): string {
  const r = new Uint8Array(16);
  globalThis.crypto.getRandomValues(r);
  return Array.from(r, (b) => ITOA64[b & 0x3f]).join("");
}

/** Хэш "$6$<salt>$<86 символов>" (rounds=5000). */
export async function sha512Crypt(password: string, salt: string = randomSalt()): Promise<string> {
  const enc = new TextEncoder();
  const P = enc.encode(password);
  const S = enc.encode(salt.slice(0, 16));
  const B = await sha512(P, S, P);
  const aParts: Uint8Array[] = [P, S, stretch(B, P.length)];
  for (let n = P.length; n > 0; n >>= 1) aParts.push(n & 1 ? B : P);
  const A = await sha512(...aParts);
  const DP = await sha512(repeat(P, P.length));
  const Pp = stretch(DP, P.length);
  const DS = await sha512(repeat(S, 16 + A[0]!));
  const Sp = stretch(DS, S.length);
  let C = A;
  for (let i = 0; i < 5000; i++) {
    const parts: Uint8Array[] = [i & 1 ? Pp : C];
    if (i % 3) parts.push(Sp);
    if (i % 7) parts.push(Pp);
    parts.push(i & 1 ? C : Pp);
    C = await sha512(...parts);
  }
  return `$6$${salt.slice(0, 16)}$${encode(C)}`;
}
