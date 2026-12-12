/**
 * @file Coding algorithms: Base64, Hex, Int16, Chars, BER and PEM
 * @version 1.76
 * @copyright 2014-2016, Rudolf Nickolaev. All rights reserved.
 */

/*
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *    
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 * 
 */

const root: any = typeof self !== 'undefined' ? self : global;
const DataError = root.DataError || Error;

function buffer(d: any): ArrayBuffer {
    if (d instanceof ArrayBuffer)
        return d;
    else if (d && d.buffer && d.buffer instanceof ArrayBuffer)
        return d.byteOffset === 0 && d.byteLength === d.buffer.byteLength ?
                d.buffer : new Uint8Array(new Uint8Array(d, d.byteOffset, d.byteLength)).buffer;
    else
        throw new DataError('CryptoOperationData required');
}

export class GostCoding {

    Base64 = {
        /**
         * Base64.decode convert BASE64 string s to ArrayBuffer
         * 
         * @param {string} s BASE64 encoded string value
         * @returns {ArrayBuffer} Binary decoded data
         */
        decode: (s: string): ArrayBuffer => {
            s = s.replace(/[^A-Za-z0-9\+\/]/g, '');
            const n = s.length,
                    k = n * 3 + 1 >> 2, r = new Uint8Array(k);

            for (let m3, m4, u24 = 0, j = 0, i = 0; i < n; i++) {
                m4 = i & 3;
                let c = s.charCodeAt(i);

                c = c > 64 && c < 91 ?
                        c - 65 : c > 96 && c < 123 ?
                        c - 71 : c > 47 && c < 58 ?
                        c + 4 : c === 43 ?
                        62 : c === 47 ?
                        63 : 0;

                u24 |= c << 18 - 6 * m4;
                if (m4 === 3 || n - i === 1) {
                    for (m3 = 0; m3 < 3 && j < k; m3++, j++) {
                        r[j] = u24 >>> (16 >>> m3 & 24) & 255;
                    }
                    u24 = 0;
                }
            }
            return r.buffer;
        },

        /**
         * Base64.encode(data) convert ArrayBuffer data to BASE64 string
         * 
         * @param {ArrayBuffer | ArrayBufferView} data Binary data for encoding
         * @returns {string} BASE64 encoded data
         */
        encode: (data: ArrayBuffer | ArrayBufferView): string => {
            const slen = 8, d = new Uint8Array(buffer(data));
            let m3 = 2, s = '';
            for (let n = d.length, u24 = 0, i = 0; i < n; i++) {
                m3 = i % 3;
                if (i > 0 && (i * 4 / 3) % (8 * slen) === 0)
                    s += '\r\n';
                u24 |= d[i] << (16 >>> m3 & 24);
                if (m3 === 2 || n - i === 1) {
                    for (let j = 18; j >= 0; j -= 6) {
                        let c = u24 >>> j & 63;
                        c = c < 26 ? c + 65 : c < 52 ? c + 71 : c < 62 ? c - 4 :
                                c === 62 ? 43 : c === 63 ? 47 : 65;
                        s += String.fromCharCode(c);
                    }
                    u24 = 0;
                }
            }
            return s.substring(0, s.length - 2 + m3) + (m3 === 2 ? '' : m3 === 1 ? '=' : '==');
        }
    };

    Chars = (() => {
        const _win1251_: Record<number, number> = {
            0x402: 0x80, 0x403: 0x81, 0x201A: 0x82, 0x453: 0x83, 0x201E: 0x84, 0x2026: 0x85, 0x2020: 0x86, 0x2021: 0x87,
            0x20AC: 0x88, 0x2030: 0x89, 0x409: 0x8A, 0x2039: 0x8B, 0x40A: 0x8C, 0x40C: 0x8D, 0x40B: 0x8E, 0x40f: 0x8f,
            0x452: 0x90, 0x2018: 0x91, 0x2019: 0x92, 0x201C: 0x93, 0x201D: 0x94, 0x2022: 0x95, 0x2013: 0x96, 0x2014: 0x97,
            0x2122: 0x99, 0x459: 0x9A, 0x203A: 0x9B, 0x45A: 0x9C, 0x45C: 0x9D, 0x45B: 0x9E, 0x45f: 0x9f,
            0xA0: 0xA0, 0x40E: 0xA1, 0x45E: 0xA2, 0x408: 0xA3, 0xA4: 0xA4, 0x490: 0xA5, 0xA6: 0xA6, 0xA7: 0xA7,
            0x401: 0xA8, 0xA9: 0xA9, 0x404: 0xAA, 0xAB: 0xAB, 0xAC: 0xAC, 0xAD: 0xAD, 0xAE: 0xAE, 0x407: 0xAf,
            0xB0: 0xB0, 0xB1: 0xB1, 0x406: 0xB2, 0x456: 0xB3, 0x491: 0xB4, 0xB5: 0xB5, 0xB6: 0xB6, 0xB7: 0xB7,
            0x451: 0xB8, 0x2116: 0xB9, 0x454: 0xBA, 0xBB: 0xBB, 0x458: 0xBC, 0x405: 0xBD, 0x455: 0xBE, 0x457: 0xBf
        };
        const _win1251back_: Record<number, number> = {};
        for (const from in _win1251_) {
            const to = _win1251_[from];
            _win1251back_[to] = parseInt(from);
        }

        return {
            decode: (s: string, charset?: string): ArrayBuffer => {
                charset = (charset || 'win1251').toLowerCase().replace('-', '');
                const r: number[] = [];
                for (let i = 0, j = s.length; i < j; i++) {
                    let c = s.charCodeAt(i);
                    if (charset === 'utf8') {
                        if (c < 0x80) {
                            r.push(c);
                        } else if (c < 0x800) {
                            r.push(0xc0 + (c >>> 6));
                            r.push(0x80 + (c & 63));
                        } else if (c < 0x10000) {
                            r.push(0xe0 + (c >>> 12));
                            r.push(0x80 + (c >>> 6 & 63));
                            r.push(0x80 + (c & 63));
                        } else if (c < 0x200000) {
                            r.push(0xf0 + (c >>> 18));
                            r.push(0x80 + (c >>> 12 & 63));
                            r.push(0x80 + (c >>> 6 & 63));
                            r.push(0x80 + (c & 63));
                        } else if (c < 0x4000000) {
                            r.push(0xf8 + (c >>> 24));
                            r.push(0x80 + (c >>> 18 & 63));
                            r.push(0x80 + (c >>> 12 & 63));
                            r.push(0x80 + (c >>> 6 & 63));
                            r.push(0x80 + (c & 63));
                        } else {
                            r.push(0xfc + (c >>> 30));
                            r.push(0x80 + (c >>> 24 & 63));
                            r.push(0x80 + (c >>> 18 & 63));
                            r.push(0x80 + (c >>> 12 & 63));
                            r.push(0x80 + (c >>> 6 & 63));
                            r.push(0x80 + (c & 63));
                        }
                    } else if (charset === 'unicode' || charset === 'ucs2' || charset === 'utf16') {
                        if (c < 0xD800 || (c >= 0xE000 && c <= 0x10000)) {
                            r.push(c >>> 8);
                            r.push(c & 0xff);
                        } else if (c >= 0x10000 && c < 0x110000) {
                            c -= 0x10000;
                            const first = ((0xffc00 & c) >> 10) + 0xD800;
                            const second = (0x3ff & c) + 0xDC00;
                            r.push(first >>> 8);
                            r.push(first & 0xff);
                            r.push(second >>> 8);
                            r.push(second & 0xff);
                        }
                    } else if (charset === 'utf32' || charset === 'ucs4') {
                        r.push(c >>> 24 & 0xff);
                        r.push(c >>> 16 & 0xff);
                        r.push(c >>> 8 & 0xff);
                        r.push(c & 0xff);
                    } else if (charset === 'win1251') {
                        if (c >= 0x80) {
                            if (c >= 0x410 && c < 0x450) // А..Яа..я
                                c -= 0x350;
                            else
                                c = _win1251_[c] || 0;
                        }
                        r.push(c);
                    } else
                        r.push(c & 0xff);
                }
                return new Uint8Array(r).buffer;
            },
            encode: (data: ArrayBuffer | ArrayBufferView, charset?: string): string => {
                charset = (charset || 'win1251').toLowerCase().replace('-', '');
                const r: string[] = [], d = new Uint8Array(buffer(data));
                for (let i = 0, n = d.length; i < n; i++) {
                    let c = d[i];
                    if (charset === 'utf8') {
                        c = c >= 0xfc && c < 0xfe && i + 5 < n ? // six bytes
                                (c - 0xfc) * 1073741824 + (d[++i] - 0x80 << 24) + (d[++i] - 0x80 << 18) + (d[++i] - 0x80 << 12) + (d[++i] - 0x80 << 6) + d[++i] - 0x80
                                : c >= 0xf8 && c < 0xfc && i + 4 < n ? // five bytes 
                                (c - 0xf8 << 24) + (d[++i] - 0x80 << 18) + (d[++i] - 0x80 << 12) + (d[++i] - 0x80 << 6) + d[++i] - 0x80
                                : c >= 0xf0 && c < 0xf8 && i + 3 < n ? // four bytes 
                                (c - 0xf0 << 18) + (d[++i] - 0x80 << 12) + (d[++i] - 0x80 << 6) + d[++i] - 0x80
                                : c >= 0xe0 && c < 0xf0 && i + 2 < n ? // three bytes 
                                (c - 0xe0 << 12) + (d[++i] - 0x80 << 6) + d[++i] - 0x80
                                : c >= 0xc0 && c < 0xe0 && i + 1 < n ? // two bytes 
                                (c - 0xc0 << 6) + d[++i] - 0x80
                                : c; // one byte 
                    } else if (charset === 'unicode' || charset === 'ucs2' || charset === 'utf16') {
                        c = (c << 8) + d[++i];
                        if (c >= 0xD800 && c < 0xE000) {
                            const first = (c - 0xD800) << 10;
                            c = d[++i];
                            c = (c << 8) + d[++i];
                            const second = c - 0xDC00;
                            c = first + second + 0x10000;
                        }
                    } else if (charset === 'utf32' || charset === 'ucs4') {
                        c = (c << 8) + d[++i];
                        c = (c << 8) + d[++i];
                        c = (c << 8) + d[++i];
                    } else if (charset === 'win1251') {
                        if (c >= 0x80) {
                            if (c >= 0xC0 && c < 0x100)
                                c += 0x350; // А..Яа..я
                            else
                                c = _win1251back_[c] || 0;
                        }
                    }
                    r.push(String.fromCharCode(c));
                }
                return r.join('');
            }
        };
    })();

    Hex = {
        decode: (s: string, endean?: boolean | string): ArrayBuffer => {
            s = s.replace(/[^A-fa-f0-9]/g, '');
            const n = Math.ceil(s.length / 2), r = new Uint8Array(n);
            s = (s.length % 2 > 0 ? '0' : '') + s;
            if (endean && ((typeof endean !== 'string') ||
                    (endean.toLowerCase().indexOf('little') < 0)))
                for (let i = 0; i < n; i++)
                    r[i] = parseInt(s.substring((n - i - 1) * 2, (n - i - 1) * 2 + 2), 16);
            else
                for (let i = 0; i < n; i++)
                    r[i] = parseInt(s.substring(i * 2, i * 2 + 2), 16);
            return r.buffer;
        },
        encode: (data: ArrayBuffer | ArrayBufferView, endean?: boolean | string): string => {
            const s: string[] = [], d = new Uint8Array(buffer(data)), n = d.length;
            if (endean && ((typeof endean !== 'string') ||
                    (endean.toLowerCase().indexOf('little') < 0)))
                for (let i = 0; i < n; i++) {
                    const j = n - i - 1;
                    s[j] = (j > 0 && j % 32 === 0 ? '\r\n' : '') +
                            ('00' + d[i].toString(16)).slice(-2);
                }
            else
                for (let i = 0; i < n; i++)
                    s[i] = (i > 0 && i % 32 === 0 ? '\r\n' : '') +
                            ('00' + d[i].toString(16)).slice(-2);
            return s.join('');
        }
    };

    Int16 = {
        decode: (s: string): ArrayBuffer => {
            s = (s || '').replace(/[^\-A-fa-f0-9]/g, '');
            if (s.length === 0)
                s = '0';
            // Signature
            let neg = false;
            if (s.charAt(0) === '-') {
                neg = true;
                s = s.substring(1);
            }
            // Align 2 chars
            while (s.charAt(0) === '0' && s.length > 1)
                s = s.substring(1);
            s = (s.length % 2 > 0 ? '0' : '') + s;
            // Padding for singanuture
            // '800000' - 'ffffff' - for positive
            // '800001' - 'ffffff' - for negative
            if ((!neg && !/^[0-7]/.test(s)) ||
                    (neg && !/^[0-7]|8[0]+$/.test(s)))
                s = '00' + s;
            // Convert hex
            const n = s.length / 2, r = new Uint8Array(n);
            let t = 0;
            for (let i = n - 1; i >= 0; --i) {
                let c = parseInt(s.substring(i * 2, i * 2 + 2), 16);
                if (neg && (c + t > 0)) {
                    c = 256 - c - t;
                    t = 1;
                }
                r[i] = c;
            }
            return r.buffer;
        },
        encode: (data: ArrayBuffer | ArrayBufferView): string => {
            const d = new Uint8Array(buffer(data)), n = d.length;
            if (d.length === 0)
                return '0x00';
            let s: string[] = [], neg = d[0] > 0x7f, t = 0;
            for (let i = n - 1; i >= 0; --i) {
                let v = d[i];
                if (neg && (v + t > 0)) {
                    v = 256 - v - t;
                    t = 1;
                }
                s[i] = ('00' + v.toString(16)).slice(-2);
            }
            let ss = s.join('');
            while (ss.charAt(0) === '0')
                ss = ss.substring(1);
            return (neg ? '-' : '') + '0x' + ss;
        }
    };

    BER = (() => {
        const encodeBER = (source: any, format?: string, onlyContent?: boolean): Uint8Array => {
            let object = source.object;
            if (object === undefined)
                object = source;

            let tagClass = source.tagClass = source.tagClass || 0;

            if (tagClass === 0) {
                let tagNumber = source.tagNumber;
                if (typeof tagNumber === 'undefined') {
                    if (typeof object === 'string') {
                        if (object === '') tagNumber = 0x05;
                        else if (/^\-?0x[0-9a-fA-F]+$/.test(object)) tagNumber = 0x02;
                        else if (/^(\d+\.)+\d+$/.test(object)) tagNumber = 0x06;
                        else if (/^[01]+$/.test(object)) tagNumber = 0x03;
                        else if (/^(true|false)$/.test(object)) tagNumber = 0x01;
                        else if (/^[0-9a-fA-F]+$/.test(object)) tagNumber = 0x04;
                        else tagNumber = 0x13;
                    } else if (typeof object === 'number') {
                        tagNumber = 0x02;
                    } else if (typeof object === 'boolean') {
                        tagNumber = 0x01;
                    } else if (object instanceof Array) {
                        tagNumber = 0x10;
                    } else if (object instanceof Date) {
                        tagNumber = 0x18;
                    } else if (object instanceof ArrayBuffer || (object && object.buffer instanceof ArrayBuffer)) {
                        tagNumber = 0x04;
                    } else
                        throw new DataError('Unrecognized type for ' + object);
                }
                source.tagNumber = tagNumber;
            }

            let tagConstructed = source.tagConstructed;
            if (typeof tagConstructed === 'undefined')
                tagConstructed = source.tagConstructed = object instanceof Array;

            let content: Uint8Array;
            if (object instanceof ArrayBuffer || (object && object.buffer instanceof ArrayBuffer)) {
                content = new Uint8Array(buffer(object));
                if (source.tagNumber === 0x03) {
                    const a = content;
                    content = new Uint8Array(a.length + 1);
                    content[0] = 0;
                    content.set(a, 1);
                }
            } else if (tagConstructed) {
                if (object instanceof Array) {
                    let bytelen = 0;
                    const ba: Uint8Array[] = [];
                    let offset = 0;
                    for (let i = 0, n = object.length; i < n; i++) {
                        ba[i] = encodeBER(object[i], format);
                        bytelen += ba[i].length;
                    }
                    if (source.tagNumber === 0x11)
                        ba.sort((a, b) => {
                            for (let i = 0, n = Math.min(a.length, b.length); i < n; i++) {
                                const r = a[i] - b[i];
                                if (r !== 0) return r;
                            }
                            return a.length - b.length;
                        });
                    if (format === 'CER') {
                        ba[object.length] = new Uint8Array(2);
                        bytelen += 2;
                    }
                    content = new Uint8Array(bytelen);
                    for (let i = 0, n = ba.length; i < n; i++) {
                        content.set(ba[i], offset);
                        offset = offset + ba[i].length;
                    }
                } else
                    throw new DataError('Constracted block can\'t be primitive');
            } else {
                let tagNumber = source.tagNumber;
                switch (tagNumber) {
                    case 0x01: // BOOLEAN
                        content = new Uint8Array(1);
                        content[0] = object ? 0xff : 0;
                        break;
                    case 0x02: // INTEGER
                    case 0x0a: // ENUMIRATED
                        content = new Uint8Array(this.Int16.decode(
                                typeof object === 'number' ? object.toString(16) : object));
                        break;
                    case 0x03: // BIT STRING
                        if (typeof object === 'string') {
                            const unusedBits = 7 - (object.length + 7) % 8;
                            const n = Math.ceil(object.length / 8);
                            content = new Uint8Array(n + 1);
                            content[0] = unusedBits;
                            for (let i = 0; i < n; i++) {
                                let c = 0;
                                for (let j = 0; j < 8; j++) {
                                    const k = i * 8 + j;
                                    c = (c << 1) + (k < object.length ? (object.charAt(k) === '1' ? 1 : 0) : 0);
                                }
                                content[i + 1] = c;
                            }
                        }
                        break;
                    case 0x04:
                        content = new Uint8Array(this.Hex.decode(
                                typeof object === 'number' ? object.toString(16) : object));
                        break;
                    case 0x06: // OBJECT IDENTIFIER
                        const a = object.match(/\d+/g), r: number[] = [];
                        for (let i = 1; i < a.length; i++) {
                            let n = +a[i], r1 = [];
                            if (i === 1)
                                n = n + a[0] * 40;
                            do {
                                r1.push(n & 0x7F);
                                n = n >>> 7;
                            } while (n);
                            for (let j = r1.length - 1; j >= 0; --j)
                                r.push(r1[j] + (j === 0 ? 0x00 : 0x80));
                        }
                        content = new Uint8Array(r);
                        break;
                    case 0x0C: // UTF8String
                        content = new Uint8Array(this.Chars.decode(object, 'utf8'));
                        break;
                    case 0x12: // NumericString
                    case 0x16: // IA5String
                    case 0x13: // PrintableString
                    case 0x14: // TeletexString
                    case 0x15: // VideotexString
                    case 0x19: // GraphicString
                    case 0x1A: // VisibleString
                    case 0x1B: // GeneralString
                        for (let i = 0, n = object.length; i < n; i++)
                            if (object.charCodeAt(i) > 255)
                                tagNumber = 0x0C;
                        if (tagNumber === 0x0C)
                            content = new Uint8Array(this.Chars.decode(object, 'utf8'));
                        else
                            content = new Uint8Array(this.Chars.decode(object, 'ascii'));
                        break;
                    case 0x17: // UTCTime
                    case 0x18: // GeneralizedTime
                        let result = object.original;
                        if (!result) {
                            const date = new Date(object);
                            date.setMinutes(date.getMinutes() + date.getTimezoneOffset());
                            let ms = tagNumber === 0x18 ? date.getMilliseconds().toString() : '';
                            while (ms.length > 0 && ms.charAt(ms.length - 1) === '0')
                                ms = ms.substring(0, ms.length - 1);
                            if (ms.length > 0)
                                ms = '.' + ms;
                            result = (tagNumber === 0x17 ? date.getFullYear().toString().slice(-2) : date.getFullYear().toString()) +
                                    ('00' + (date.getMonth() + 1)).slice(-2) +
                                    ('00' + date.getDate()).slice(-2) +
                                    ('00' + date.getHours()).slice(-2) +
                                    ('00' + date.getMinutes()).slice(-2) +
                                    ('00' + date.getSeconds()).slice(-2) + ms + 'Z';
                        }
                        content = new Uint8Array(this.Chars.decode(result, 'ascii'));
                        break;
                    case 0x1C: // UniversalString
                        content = new Uint8Array(this.Chars.decode(object, 'utf32'));
                        break;
                    case 0x1E: // BMPString
                        content = new Uint8Array(this.Chars.decode(object, 'utf16'));
                        break;
                }
            }

            if (!content)
                content = new Uint8Array(0);

            let tagNumber = source.tagNumber;
            if (!tagConstructed && format === 'CER') {
                let k: number | undefined;
                switch (tagNumber) {
                    case 0x03: k = 1;
                    case 0x04:
                    case 0x0C:
                    case 0x12:
                    case 0x13:
                    case 0x14:
                    case 0x15:
                    case 0x16:
                    case 0x19:
                    case 0x1A:
                    case 0x1B:
                    case 0x1C:
                    case 0x1E:
                        k = k || 0;
                        const size = 1000;
                        let bytelen = 0;
                        const ba: Uint8Array[] = [];
                        let offset = 0;
                        for (let i = k, n = content.length; i < n; i += size - k) {
                            const part = new Uint8Array(content.buffer, content.byteOffset + i, Math.min(size - k, n - i));
                            ba.push(encodeBER({
                                object: part,
                                tagNumber: tagNumber,
                                tagClass: 0,
                                tagConstructed: false
                            }, format));
                            bytelen += ba[ba.length - 1].length;
                        }
                        ba.push(new Uint8Array(2));
                        bytelen += 2;
                        const newContent = new Uint8Array(bytelen);
                        for (let i = 0, n = ba.length; i < n; i++) {
                            newContent.set(ba[i], offset);
                            offset = offset + ba[i].length;
                        }
                        content = newContent;
                }
            }

            source.content = content;
            if (onlyContent)
                return content;

            const ha: number[] = [];
            let first = source.tagClass === 3 ? 0xC0 : source.tagClass === 2 ? 0x80 :
                    source.tagClass === 1 ? 0x40 : 0x00;
            if (tagConstructed)
                first |= 0x20;
            if (tagNumber < 0x1F) {
                first |= tagNumber & 0x1F;
                ha.push(first);
            } else {
                first |= 0x1F;
                ha.push(first);
                let n = tagNumber;
                const ha1 = [];
                do {
                    ha1.push(n & 0x7F);
                    n = n >>> 7;
                } while (n)
                for (let j = ha1.length - 1; j >= 0; --j)
                    ha.push(ha1[j] + (j === 0 ? 0x00 : 0x80));
            }
            if (tagConstructed && format === 'CER') {
                ha.push(0x80);
            } else {
                const len = content.length;
                if (len > 0x7F) {
                    let l2 = len;
                    const ha2 = [];
                    do {
                        ha2.push(l2 & 0xff);
                        l2 = l2 >>> 8;
                    } while (l2);
                    ha.push(ha2.length + 0x80);
                    for (let j = ha2.length - 1; j >= 0; --j)
                        ha.push(ha2[j]);
                } else {
                    ha.push(len);
                }
            }
            const header = source.header = new Uint8Array(ha);
            const block = new Uint8Array(header.length + content.length);
            block.set(header, 0);
            block.set(content, header.length);
            return block;
        };

        const decodeBER = (source: any, offset: number = 0): any => {
            let pos = offset;
            let tagNumber: number, tagClass: number, tagConstructed: boolean,
                    content: Uint8Array, header: Uint8Array, bufferData: Uint8Array | null, sub: any[] | null, len: number | null;

            if (source.object) {
                tagNumber = source.tagNumber;
                tagClass = source.tagClass;
                tagConstructed = source.tagConstructed;
                content = source.content;
                header = source.header;
                bufferData = source.object instanceof ArrayBuffer ? new Uint8Array(source.object) : null;
                sub = source.object instanceof Array ? source.object : null;
                len = bufferData && bufferData.length || null;
            } else {
                const d = source;
                let buf = d[pos++];
                tagNumber = buf & 0x1f;
                tagClass = buf >> 6;
                tagConstructed = (buf & 0x20) !== 0;
                if (tagNumber === 0x1f) {
                    tagNumber = 0;
                    do {
                        if (tagNumber > 0x1fffffffffff80)
                            throw new DataError('Convertor not supported tag number more then (2^53 - 1) at position ' + offset);
                        buf = d[pos++];
                        tagNumber = (tagNumber << 7) + (buf & 0x7f);
                    } while (buf & 0x80);
                }

                buf = d[pos++];
                len = buf & 0x7f;
                if (len !== buf) {
                    if (len > 6)
                        throw new DataError('Length over 48 bits not supported at position ' + offset);
                    if (len === 0)
                        len = null;
                    else {
                        buf = 0;
                        for (let i = 0; i < len; ++i)
                            buf = (buf << 8) + d[pos++];
                        len = buf;
                    }
                }

                const start = pos;
                sub = null;

                if (tagConstructed) {
                    sub = [];
                    if (len !== null) {
                        const end = start + len;
                        while (pos < end) {
                            const s = decodeBER(d, pos);
                            sub.push(s);
                            pos += s.header.length + s.content.length;
                        }
                    } else {
                        try {
                            for (; ; ) {
                                const s = decodeBER(d, pos);
                                pos += s.header.length + s.content.length;
                                if (s.tagClass === 0x00 && s.tagNumber === 0x00)
                                    break;
                                sub.push(s);
                            }
                            len = pos - start;
                        } catch (e) {
                            throw new DataError('Exception ' + e + ' while decoding undefined length content at offset ' + start);
                        }
                    }
                }

                header = new Uint8Array(d.buffer, d.byteOffset + offset, start - offset);
                content = new Uint8Array(d.buffer, d.byteOffset + start, len || 0);
                bufferData = content;
            }

            if (sub !== null && tagClass === 0) {
                let k: number | undefined;
                switch (tagNumber) {
                    case 0x03: k = 1;
                    case 0x04:
                    case 0x0C:
                    case 0x12:
                    case 0x13:
                    case 0x14:
                    case 0x15:
                    case 0x16:
                    case 0x19:
                    case 0x1A:
                    case 0x1B:
                    case 0x1C:
                    case 0x1E:
                        k = k || 0;
                        if (sub.length === 0)
                            throw new DataError('No constructed encoding content of string type');
                        let totalLen = k;
                        for (let i = 0, n = sub.length; i < n; i++) {
                            const s = sub[i];
                            if (s.tagClass !== tagClass || s.tagNumber !== tagNumber || s.tagConstructed)
                                throw new DataError('Invalid constructed encoding of string type');
                            totalLen += s.content.length - k;
                        }
                        const newBuffer = new Uint8Array(totalLen);
                        for (let i = 0, n = sub.length, j = k; i < n; i++) {
                            const s = sub[i];
                            if (k > 0)
                                newBuffer.set(s.content.subarray(1), j);
                            else
                                newBuffer.set(s.content, j);
                            j += s.content.length - k;
                        }
                        bufferData = newBuffer;
                        tagConstructed = false;
                        sub = null;
                        break;
                }
            }

            let object: any = '';
            if (sub === null) {
                if (len === null) throw new DataError('Invalid tag with undefined length');
                if (tagClass === 0) {
                    switch (tagNumber) {
                        case 0x01: object = bufferData![0] !== 0; break;
                        case 0x02:
                        case 0x0a:
                            if (len > 6) object = this.Int16.encode(bufferData!);
                            else {
                                let v = bufferData![0];
                                if (bufferData![0] > 0x7f) v = v - 256;
                                for (let i = 1; i < len; i++) v = v * 256 + bufferData![i];
                                object = v;
                            }
                            break;
                        case 0x03:
                            if (len > 5) object = new Uint8Array(bufferData!.subarray(1)).buffer;
                            else {
                                const unusedBit = bufferData![0], skip = unusedBit, s: string[] = [];
                                for (let i = len - 1; i >= 1; --i) {
                                    const b = bufferData![i];
                                    for (let j = skip; j < 8; ++j) s.push((b >> j) & 1 ? '1' : '0');
                                }
                                object = s.reverse().join('');
                            }
                            break;
                        case 0x04: object = new Uint8Array(bufferData!).buffer; break;
                        case 0x06:
                            let s = '', n = 0, bits = 0;
                            for (let i = 0; i < len; ++i) {
                                const v = bufferData![i];
                                n = (n << 7) + (v & 0x7F);
                                bits += 7;
                                if (!(v & 0x80)) {
                                    if (s === '') {
                                        const m = n < 80 ? n < 40 ? 0 : 1 : 2;
                                        s = m + "." + (n - m * 40);
                                    } else s += "." + n.toString();
                                    n = 0; bits = 0;
                                }
                            }
                            object = s;
                            break;
                        case 0x10:
                        case 0x11: object = []; break;
                        case 0x0C: object = this.Chars.encode(bufferData!, 'utf8'); break;
                        case 0x12:
                        case 0x13:
                        case 0x14:
                        case 0x15:
                        case 0x16:
                        case 0x19:
                        case 0x1A:
                        case 0x1B: object = this.Chars.encode(bufferData!, 'ascii'); break;
                        case 0x1C: object = this.Chars.encode(bufferData!, 'utf32'); break;
                        case 0x1E: object = this.Chars.encode(bufferData!, 'utf16'); break;
                        case 0x17:
                        case 0x18:
                            const shortYear = tagNumber === 0x17;
                            const timeStr = this.Chars.encode(bufferData!, 'ascii');
                            const m = (shortYear ?
                                    /^(\d\d)(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])([01]\d|2[0-3])(?:([0-5]\d)(?:([0-5]\d)(?:[.,](\d{1,3}))?)?)?(Z|[-+](?:[0]\d|1[0-2])([0-5]\d)?)?$/ :
                                    /^(\d\d\d\d)(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])([01]\d|2[0-3])(?:([0-5]\d)(?:([0-5]\d)(?:[.,](\d{1,3}))?)?)?(Z|[-+](?:[0]\d|1[0-2])([0-5]\d)?)?$/).exec(timeStr);
                            if (!m) throw new DataError('Unrecognized time format');
                            let year = +m[1];
                            if (shortYear) year += (year < 50) ? 2000 : 1900;
                            const dt: any = new Date(year, +m[2] - 1, +m[3], +(m[4] || '0'), +(m[5] || '0'), +(m[6] || '0'), +(m[7] || '0'));
                            let tz = dt.getTimezoneOffset();
                            if (m[8] || tagNumber === 0x17) {
                                if (m[8] && m[8].toUpperCase() !== 'Z' && m[9]) tz = tz + parseInt(m[9]);
                                dt.setMinutes(dt.getMinutes() - tz);
                            }
                            dt.original = timeStr;
                            object = dt;
                            break;
                    }
                } else object = new Uint8Array(bufferData!).buffer;
            } else object = sub;

            return {
                tagConstructed,
                tagClass,
                tagNumber,
                header,
                content,
                object
            };
        };

        return {
            encode: (object: any, format?: string, onlyContent?: boolean): ArrayBuffer => {
                return encodeBER(object, format, onlyContent).buffer;
            },
            decode: (data: any): any => {
                return decodeBER(data.object ? data : new Uint8Array(buffer(data)), 0);
            }
        };
    })();

    PEM = {
        encode: (data: any, name?: string): string => {
            return (name ? '-----BEGIN ' + name.toUpperCase() + '-----\r\n' : '') +
                    this.Base64.encode(data instanceof ArrayBuffer || (data && data.buffer instanceof ArrayBuffer) ? data : this.BER.encode(data)) +
                    (name ? '\r\n-----END ' + name.toUpperCase() + '-----' : '');
        },
        decode: (s: string, name?: string, deep?: boolean, index?: number): any => {
            const re1 = /([A-Za-z0-9\+\/\s\=]+)/g;
            let valid = re1.exec(s);
            if (valid && valid[1].length !== s.length)
                valid = null;
            if (!valid && name) {
                const re2 = new RegExp(
                        '-----\\s?BEGIN ' + name.toUpperCase() +
                        '-----([A-Za-z0-9\\+\\/\\s\\=]+)-----\\s?END ' +
                        name.toUpperCase() + '-----', 'g');
                valid = re2.exec(s);
            }
            if (!valid) {
                const re3 = new RegExp(
                        '-----\\s?BEGIN [A-Z0-9\\s]+' +
                        '-----([A-Za-z0-9\\+\\/\\s\\=]+)-----\\s?END ' +
                        '[A-Z0-9\\s]+-----', 'g');
                valid = re3.exec(s);
            }
            const r = valid && valid[1 + (index || 0)];
            if (!r)
                throw new DataError('Not valid PEM format');
            let out = this.Base64.decode(r);
            if (deep)
                out = this.BER.decode(out);
            return out;
        }
    };
}
