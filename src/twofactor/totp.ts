import { Secret, TOTP, URI } from 'otpauth';

const BASE32_PATTERN = /^[A-Z2-7]+=*$/;
const INVALID_TOTP_ERROR =
  'TOTP シードの形式が不正です（Base32 文字列または otpauth://totp/... URI を指定してください）';

export function parseTotpSecret(rawSecret: string): TOTP {
  const trimmed = rawSecret.trim();
  if (trimmed.length === 0) {
    throw new Error(INVALID_TOTP_ERROR);
  }

  if (trimmed.toLowerCase().startsWith('otpauth://')) {
    let parsed: ReturnType<typeof URI.parse>;
    try {
      parsed = URI.parse(trimmed);
    } catch {
      throw new Error(INVALID_TOTP_ERROR);
    }
    if (!(parsed instanceof TOTP) || parsed.secret.bytes.length === 0) {
      throw new Error(INVALID_TOTP_ERROR);
    }
    return parsed;
  }

  const cleaned = trimmed.replace(/[\s-]+/g, '').toUpperCase();
  const unpadded = cleaned.replace(/=+$/, '');
  if (unpadded.length < 8 || !BASE32_PATTERN.test(cleaned)) {
    throw new Error(INVALID_TOTP_ERROR);
  }

  try {
    const secret = Secret.fromBase32(cleaned);
    if (secret.bytes.length === 0) {
      throw new Error(INVALID_TOTP_ERROR);
    }
    return new TOTP({
      secret,
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
    });
  } catch {
    throw new Error(INVALID_TOTP_ERROR);
  }
}

export function validateTotpSecret(secret: string): void {
  parseTotpSecret(secret);
}

export function generateTotp(secret: string, now: number | Date = Date.now()): string {
  const totp = parseTotpSecret(secret);
  const timestamp = now instanceof Date ? now.getTime() : now;
  return totp.generate({ timestamp });
}
