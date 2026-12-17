import { describe, expect, it } from 'vitest';
import { normalize } from '../src/core/normalize.js';

describe('normalize', () => {
  it('converts fullwidth characters to halfwidth via NFKC and lowercases ASCII', () => {
    expect(normalize('ＧｉｔＨｕｂ　１２３')).toBe('github123');
    expect(normalize('AWS Console')).toBe('awsconsole');
    expect(normalize('ｱｲｳｴｵ')).toBe('アイウエオ');
  });

  it('converts hiragana to katakana', () => {
    expect(normalize('らくてん')).toBe('ラクテン');
    expect(normalize('ぎんこう・ぽーたる')).toBe('ギンコウポータル');
    expect(normalize('ぁぃぅぇぉっゃゅょゎ')).toBe('ァィゥェォッャュョヮ');
    expect(normalize('がぎぐげごぱぴぷぺぽ')).toBe('ガギグゲゴパピプペポ');
  });

  it('strips whitespace, punctuation, and symbols', () => {
    expect(normalize('Example (Prod) - Login_Page! @#$%^&*+=')).toBe('exampleprodloginpage');
    expect(normalize('楽天カード（個人用）・管理画面！')).toBe('楽天カード個人用管理画面');
    expect(normalize('  \t\n Foo / Bar : Baz  ')).toBe('foobarbaz');
  });

  it('produces identical normalized forms for equivalent inputs', () => {
    expect(normalize('みずほ 銀行（個人）')).toBe(normalize('ミズホ銀行個人'));
    expect(normalize('ＮＴＴドコモ')).toBe(normalize('nttどこも'));
  });
});
