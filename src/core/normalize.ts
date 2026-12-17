const HIRAGANA_PATTERN = /[\u3041-\u3096\u309D-\u309E]/g;
const STRIP_PATTERN = /[\s\p{P}\p{S}]/gu;

export function normalize(input: string): string {
  return input
    .normalize('NFKC')
    .toLowerCase()
    .replace(HIRAGANA_PATTERN, (char) => String.fromCharCode(char.charCodeAt(0) + 0x60))
    .replace(STRIP_PATTERN, '');
}
