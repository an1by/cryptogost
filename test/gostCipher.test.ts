import { describe, it, expect } from 'bun:test';
import { gostCrypto, gostEngine } from '../src/index';

describe('GOST Cipher', () => {

    const Hex = gostCrypto.coding.Hex;

    const TestSBox = new Uint8Array([
        0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7, 0x8, 0x9, 0xA, 0xB, 0xC, 0xD, 0xE, 0xF,
        0xF, 0xE, 0xD, 0xC, 0xB, 0xA, 0x9, 0x8, 0x7, 0x6, 0x5, 0x4, 0x3, 0x2, 0x1, 0x0,
        0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7, 0x8, 0x9, 0xA, 0xB, 0xC, 0xD, 0xE, 0xF,
        0xF, 0xE, 0xD, 0xC, 0xB, 0xA, 0x9, 0x8, 0x7, 0x6, 0x5, 0x4, 0x3, 0x2, 0x1, 0x0,
        0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7, 0x8, 0x9, 0xA, 0xB, 0xC, 0xD, 0xE, 0xF,
        0xF, 0xE, 0xD, 0xC, 0xB, 0xA, 0x9, 0x8, 0x7, 0x6, 0x5, 0x4, 0x3, 0x2, 0x1, 0x0,
        0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7, 0x8, 0x9, 0xA, 0xB, 0xC, 0xD, 0xE, 0xF,
        0xF, 0xE, 0xD, 0xC, 0xB, 0xA, 0x9, 0x8, 0x7, 0x6, 0x5, 0x4, 0x3, 0x2, 0x1, 0x0
    ]);

    function perform(algorithm: any, key: string, input: string, output?: string) {
        if (algorithm.iv && typeof algorithm.iv === 'string')
            algorithm.iv = Hex.decode(algorithm.iv);

        const cipher = gostEngine.getGostCipher(algorithm);
        const keyData = Hex.decode(key);
        const inputData = Hex.decode(input);

        // Encrypt
        const encrypted = cipher.encrypt(keyData, inputData);
        const encryptedHex = Hex.encode(encrypted).toLowerCase();
        if (output) {
            expect(encryptedHex).toBe(output.toLowerCase());
        }

        // Decrypt
        const decrypted = cipher.decrypt(keyData, encrypted);
        const decryptedHex = Hex.encode(decrypted).toLowerCase();
        expect(decryptedHex).toBe(input.toLowerCase());
    }

    function performMac(algorithm: any, key: string, input: string, output?: string) {
        if (algorithm.iv && typeof algorithm.iv === 'string')
            algorithm.iv = Hex.decode(algorithm.iv);

        const cipher = gostEngine.getGostCipher(algorithm);
        const keyData = Hex.decode(key);
        const inputData = Hex.decode(input);

        // Sign
        const signature = (cipher as any).sign(keyData, inputData);
        const signatureHex = Hex.encode(signature).toLowerCase();
        if (output) {
            expect(signatureHex).toBe(output.toLowerCase());
        }

        // Verify
        const verified = (cipher as any).verify(keyData, signature, inputData);
        expect(verified).toBe(true);
    }

    function performWrap(algorithm: any, key: string, input: string, output?: string) {
        if (algorithm.ukm && typeof algorithm.ukm === 'string')
            algorithm.ukm = Hex.decode(algorithm.ukm);

        const cipher = gostEngine.getGostCipher(algorithm);
        const keyData = Hex.decode(key);
        const inputData = Hex.decode(input);

        // Wrap
        const wrapped = cipher.wrapKey(keyData, inputData);
        const wrappedHex = Hex.encode(wrapped).toLowerCase();
        if (output) {
            expect(wrappedHex).toBe(output.toLowerCase());
        }

        // Unwrap
        const unwrapped = cipher.unwrapKey(keyData, wrapped);
        const unwrappedHex = Hex.encode(unwrapped).toLowerCase();
        expect(unwrappedHex).toBe(input.toLowerCase());
    }

    describe('GOST 28147-89/GOST R 34.12-2015', () => {

        it('Test 01: GOST 28147 D-TEST', () => {
            perform({ name: 'GOST 28147', sBox: 'D-TEST' },
                '546d203368656c326973652073736e62206167796967747473656865202c3d73',
                '0000000000000000', '1b0bbc32cebcab42');
        });

        it('Test 02: GOST 28147 CBC D-TEST', () => {
            perform({ name: 'GOST 28147', block: 'CBC', iv: '1234567890abcdef', sBox: 'D-TEST' },
                '00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF',
                'bc350e71aac5f5c2', 'd35ab653493b49f5');
        });

        it('Test 03: GOST 28147 CTR D-TEST', () => {
            perform({ name: 'GOST 28147', block: 'CTR', iv: '1234567890abcdef', sBox: 'D-TEST' },
                '0011223344556677889900112233445566778899001122334455667788990011',
                'bc350e71aa11345709acde', '8824c124c4fd14301fb1e8');
        });

        it('Test 04: GOST 28147 CFB D-TEST', () => {
            perform({ name: 'GOST 28147', block: 'CFB', iv: 'aafd12f659cae634', sBox: 'D-TEST' },
                'aafd12f659cae63489b479e5076ddec2f06cb58faafd12f659cae63489b479e5',
                '000102030405060708090a0b0c0d0e0fff0102030405060708090a0b0c0d0e0f',
                '29b7083e0a6d955ca0ec5b04fdb4ea41949f1dd2efdf17baffc1780b031f3934');
        });

        it('Test 05: GOST 28147 D-TEST (repeated)', () => {
            perform({ name: 'GOST 28147', sBox: 'D-TEST' },
                '546d203368656c326973652073736e62206167796967747473656865202c3d73',
                '0000000000000000', '1b0bbc32cebcab42');
        });

        it('Test 06: GOST 28147 CFB D-TEST with IV', () => {
            perform({ name: 'GOST 28147', block: 'CFB', iv: '1234567890abcdef', sBox: 'D-TEST' },
                '546d203368656c326973652073736e62206167796967747473656865202c3d73',
                '0000000000000000', 'b587f7a0814c911d');
        });

        it('Test 07: GOST 28147 CFB E-TEST', () => {
            perform({ name: 'GOST 28147', block: 'CFB', iv: '1234567890abcdef', sBox: 'E-TEST' },
                '546d203368656c326973652073736e62206167796967747473656865202c3d73',
                '0000000000000000', 'e8287f53f991d52b');
        });

        it('Test 08: GOST 28147 CFB 64 E-A', () => {
            perform({ name: 'GOST 28147', block: 'CFB', shiftBits: 64, iv: '1234567890abcdef', sBox: 'E-A' },
                '546d203368656c326973652073736e62206167796967747473656865202c3d73',
                '0000000000000000', 'c41009dba22ebe35');
        });

        it('Test 09: GOST 28147 CFB 8 E-B', () => {
            perform({ name: 'GOST 28147', block: 'CFB', iv: '1234567890abcdef', sBox: 'E-B', shiftBits: 8 },
                '546d203368656c326973652073736e62206167796967747473656865202c3d73',
                '0000000000000000', '80d8723fcd3aba28');
        });

        it('Test 10: GOST 28147 CFB 8 E-C', () => {
            perform({ name: 'GOST 28147', block: 'CFB', shiftBits: 8, iv: '1234567890abcdef', sBox: 'E-C' },
                '546d203368656c326973652073736e62206167796967747473656865202c3d73',
                '0000000000000000', '739f6f95068499b5');
        });

        it('Test 11: GOST 28147 CFB 8 E-D', () => {
            perform({ name: 'GOST 28147', block: 'CFB', shiftBits: 8, iv: '1234567890abcdef', sBox: 'E-D' },
                '546d203368656c326973652073736e62206167796967747473656865202c3d73',
                '0000000000000000', '4663f720f4340f57');
        });

        it('Test 12: GOST 28147 CFB 8 D-A', () => {
            perform({ name: 'GOST 28147', block: 'CFB', shiftBits: 8, iv: '1234567890abcdef', sBox: 'D-A' },
                '546d203368656c326973652073736e62206167796967747473656865202c3d73',
                '0000000000000000', '5bb0a31d218ed564');
        });

        it('Test 13: GOST 28147 CFB 8 with custom sBox', () => {
            perform({ name: 'GOST 28147', block: 'CFB', shiftBits: 8, iv: '1234567890abcdef', sBox: TestSBox },
                '546d203368656c326973652073736e62206167796967747473656865202c3d73',
                '0000000000000000', 'c3af96ef788667c5');
        });

        it('Test 14: GOST 28147 CTR E-A', () => {
            perform({ name: 'GOST 28147', block: 'CTR', iv: '1234567890abcdef', sBox: 'E-A' },
                '4ef72b778f0b0bebeef4f077551cb74a927b470ad7d7f2513454569a247e989d',
                'bc350e71aa11345709acde', '1bcc2282707c676fb656dc');
        });

        it('Test 15: GOST 28147 ECB E-Z', () => {
            perform({ name: 'GOST 28147', block: 'ECB', sBox: 'E-Z' },
                '8182838485868788898a8b8c8d8e8f80d1d2d3d4d5d6d7d8d9dadbdcdddedfd0',
                '0102030405060708f1f2f3f4f5f6f7f8', 'ce5a5ed7e0577a5fd0cc85ce31635b8b');
        });

        describe('MAC sign/verify', () => {
            const gkeyBytes5 = "6d145dc993f4019e104280df6fcd8cd8e01e101e4c113d7ec4f469ce6dcd9e49";
            const input5 = "7768617420646f2079612077616e7420666f72206e6f7468696e673f";
            const output5 = "93468a46";

            it('Test 16: MAC sign/verify 1', () => {
                performMac({ name: 'GOST 28147', mode: 'MAC', sBox: 'E-A' }, gkeyBytes5, input5, output5);
            });

            it('Test 17: MAC sign/verify 2', () => {
                performMac({ name: 'GOST 28147', mode: 'MAC', sBox: 'E-A' }, gkeyBytes5, input5, output5);
            });
        });

        describe('Padding', () => {
            const key = '546d203368656c326973652073736e62206167796967747473656865202c3d73';
            it('Test 18: BIT padding 1', () => {
                perform({ name: 'GOST 28147', sBox: 'D-TEST', padding: 'BIT' }, key, 'fedcba98765432');
            });
            it('Test 19: BIT padding 2', () => {
                perform({ name: 'GOST 28147', sBox: 'D-TEST', padding: 'BIT' }, key, 'fedcba9876543210');
            });
            it('Test 20: PKCS5 padding 1', () => {
                perform({ name: 'GOST 28147', sBox: 'D-TEST', padding: 'PKCS5' }, key, 'fedcba98765432');
            });
            it('Test 21: PKCS5 padding 2', () => {
                perform({ name: 'GOST 28147', sBox: 'D-TEST', padding: 'PKCS5' }, key, 'fedcba9876543210');
            });
            it('Test 22: ZERO padding', () => {
                perform({ name: 'GOST 28147', sBox: 'D-TEST', padding: 'ZERO' }, key, 'fedcba9876543210');
            });
        });

        describe('Key meshing', () => {
            const key = '4ef72b778f0b0bebeef4f077551cb74a927b470ad7d7f2513454569a247e989d';
            const input = new Array(10001).join('61');

            it('Test 23: CFB with CP meshing', () => {
                perform({ name: 'GOST 28147', block: 'CFB', keyMeshing: 'CP', iv: '1234567890abcdef', sBox: 'E-A' }, key, input);
            });
            it('Test 24: CBC with CP meshing', () => {
                perform({ name: 'GOST 28147', block: 'CBC', keyMeshing: 'CP', iv: '1234567890abcdef', sBox: 'E-A' }, key, input);
            });
            it('Test 25: CTR with CP meshing', () => {
                perform({ name: 'GOST 28147', block: 'CTR', keyMeshing: 'CP', iv: '1234567890abcdef', sBox: 'E-A' }, key, input);
            });
            it('Test 26: MAC with CP meshing', () => {
                performMac({ name: 'GOST 28147', mode: 'MAC', keyMeshing: 'CP', iv: '1234567890abcdef', sBox: 'E-A' }, key, input);
            });
        });

        describe('Key wrapping', () => {
            const key = 'aafd12f659cae63489b479e5076ddec2f06cb58faafd12f659cae63489b479e5';
            const input = '6d145dc993f4019e104280df6fcd8cd8e01e101e4c113d7ec4f469ce6dcd9e49';

            it('Test 27: KW D-TEST', () => {
                performWrap({ name: 'GOST 28147', mode: 'KW', ukm: '1234567890abcdef', sBox: 'D-TEST' }, key, input, 'af502015229a831dc82b4d32dc00173f5d43d921e5e09cc09ce947c777414397022a90c7');
            });
            it('Test 28: KW E-A', () => {
                performWrap({ name: 'GOST 28147', mode: 'KW', ukm: '1234567890abcdef', sBox: 'E-A' }, key, input);
            });
            it('Test 29: CP wrapping D-TEST', () => {
                performWrap({ name: 'GOST 28147', sBox: 'D-TEST', ukm: '1234567890abcdef', keyWrapping: 'CP' }, key, input, '16256f060dd3b3d8734a9fcc9ab4c3d04e777dc5c46a2f4c3e411e3597a5bfc32b41e492');
            });
            it('Test 30: CP wrapping E-A', () => {
                performWrap({ name: 'GOST 28147', mode: 'KW', keyWrapping: 'CP', ukm: '1234567890abcdef', sBox: 'E-A' }, key, input);
            });
            it('Test 31: SC wrapping E-SC', () => {
                const keySC = '2208cd6bc96a' +
                    '009f05175f635bee6cc09c78260b9b7eee1e070d346462e6881bbf572f436df5' +
                    '716b1212a9fba3d022db4aed0a18530ae6c62d9bdd206479805ce652c17bc9cc' +
                    '07dcdce25cba19276285f6c54dfa940ab55473bde2d8338eaaedc59cdd808619' +
                    'f75296db91e016b588c0650686ff6929258a76d5ca7ba91b7fa87f41b2deb535' +
                    'a66b489a5485ac68971e00658836ce358dcda04b358621ebf08ce062b671d84a' +
                    '30706495ee2ed7d0f0a6a3e171a9daba04b582c3b7113905053a5b9254c7e08b' +
                    'ea27cb66e19699db55444f1e1f1b5a3b7db7cbcc04728e225e67ab8099dc82b1' +
                    '5d6f4f794c0f584718252fb2d9ffffe6d2adc4c86616466fe032ed28790e6af6';
                const inputSC = '5a7145b0ee4c080e0fcf689e5222c25876ac9d2b25a68fb3357eea8f849d6272';
                const outputSC = '7c34bf4e03d0bc120768164f355cf6180b32851e2ad6fc22b386bbea17fa1d5f1789eb95';
                performWrap({ name: 'GOST 28147', mode: 'KW', keyWrapping: 'SC', sBox: 'E-SC' }, keySC, inputSC, outputSC);
            });
        });

        describe('GOST R 34.12-2015/64bits', () => {
            const key64 = 'ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff';
            const inp64 = '92def06b3c130a59db54c704f8189d204a98fb2e67a8024c8912409b17b57e41';

            it('Test 32: GOST R 34.12-2015 default', () => {
                perform({ name: 'GOST R 34.12', version: 2015 }, key64, 'fedcba9876543210', '4ee901e5c2d8ca3d');
            });
            it('Test 33: ECB', () => {
                perform({ name: 'GOST R 34.12', version: 2015, block: 'ECB' }, key64, inp64, '2b073f0494f372a0de70e715d3556e4811d8d9e9eacfbc1e7c68260996c67efb');
            });
            it('Test 34: CTR', () => {
                perform({ name: 'GOST R 34.12', version: 2015, block: 'CTR', iv: '12345678' }, key64, inp64, '4e98110c97b7b93c3e250d93d6e85d69136d868807b2dbef568eb680ab52a12d');
            });
            it('Test 35: CBC', () => {
                perform({ name: 'GOST R 34.12', version: 2015, block: 'CBC', iv: '1234567890abcdef234567890abcdef134567890abcdef12' }, key64, inp64, '96d1b05eea683919aff76129abb937b95058b4a1c4bc001920b78b1a7cd7e667');
            });
            it('Test 36: CFB', () => {
                perform({ name: 'GOST R 34.12', version: 2015, block: 'CFB', iv: '1234567890abcdef234567890abcdef1' }, key64, inp64, 'db37e0e266903c830d46644c1f9a089c24bdd2035315d38bbcc0321421075505');
            });
            it('Test 37: OFB', () => {
                perform({ name: 'GOST R 34.12', version: 2015, block: 'OFB', iv: '1234567890abcdef234567890abcdef1' }, key64, inp64, 'db37e0e266903c830d46644c1f9a089ca0f83062430e327ec824efb8bd4fdb05');
            });
            it('Test 38: MAC', () => {
                performMac({ name: 'GOST R 34.12', version: 2015, mode: 'MAC' }, key64, inp64, '154e7210');
            });
        });

        describe('GOST R 34.12-2015/128bits', () => {
            const key128 = '8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef';
            const inp128 = '1122334455667700ffeeddccbbaa998800112233445566778899aabbcceeff0a112233445566778899aabbcceeff0a002233445566778899aabbcceeff0a0011';

            it('Test 39: GOST R 34.12-2015/128 default 1', () => {
                perform({ name: 'GOST R 34.12', version: 2015, length: 128 }, key128, '1122334455667700ffeeddccbbaa9988', '7f679d90bebc24305a468d42b9d4edcd');
            });
            it('Test 40: GOST R 34.12-2015/128 default 2', () => {
                perform({ name: 'GOST R 34.12', version: 2015, length: 128 }, key128, inp128, '7f679d90bebc24305a468d42b9d4edcdb429912c6e0032f9285452d76718d08bf0ca33549d247ceef3f5a5313bd4b157d0b09ccde830b9eb3a02c4c5aa8ada98');
            });
            it('Test 41: CTR', () => {
                perform({ name: 'GOST R 34.12', version: 2015, length: 128, block: 'CTR', iv: '1234567890abcef0' }, key128, inp128, 'f195d8bec10ed1dbd57b5fa240bda1b885eee733f6a13e5df33ce4b33c45dee4a5eae88be6356ed3d5e877f13564a3a5cb91fab1f20cbab6d1c6d15820bdba73');
            });
            it('Test 42: OFB', () => {
                perform({ name: 'GOST R 34.12', version: 2015, length: 128, block: 'OFB', iv: '1234567890abcef0a1b2c3d4e5f0011223344556677889901213141516171819' }, key128, inp128, '81800a59b1842b24ff1f795e897abd95ed5b47a7048cfab48fb521369d9326bf66a257ac3ca0b8b1c80fe7fc10288a13203ebbc066138660a0292243f6903150');
            });
            it('Test 43: CBC', () => {
                perform({ name: 'GOST R 34.12', version: 2015, length: 128, block: 'CBC', iv: '1234567890abcef0a1b2c3d4e5f0011223344556677889901213141516171819' }, key128, inp128, '689972d4a085fa4d90e52e3d6d7dcc272826e661b478eca6af1e8e448d5ea5acfe7babf1e91999e85640e8b0f49d90d0167688065a895c631a2d9a1560b63970');
            });
            it('Test 44: CFB', () => {
                perform({ name: 'GOST R 34.12', version: 2015, length: 128, block: 'CFB', iv: '1234567890abcef0a1b2c3d4e5f0011223344556677889901213141516171819' }, key128, inp128, '81800a59b1842b24ff1f795e897abd95ed5b47a7048cfab48fb521369d9326bf79f2a8eb5cc68d38842d264e97a238b54ffebecd4e922de6c75bd9dd44fbf4d1');
            });
            it('Test 45: MAC', () => {
                performMac({ name: 'GOST R 34.12', version: 2015, length: 128, mode: 'MAC' }, key128, inp128, '336f4d296059fbe3');
            });
        });

        describe('RC2', () => {
            it('Test 46: RC2-63', () => {
                perform({ name: 'RC2', version: 1, length: 63 }, '0000000000000000', '0000000000000000', 'ebb773f993278eff');
            });
            it('Test 47: RC2-64', () => {
                perform({ name: 'RC2', version: 1, length: 64 }, 'ffffffffffffffff', 'ffffffffffffffff', '278b27e42e2f0d49');
            });
            it('Test 48: RC2-64 key/input', () => {
                perform({ name: 'RC2', version: 1, length: 64 }, '3000000000000000', '1000000000000001', '30649edf9be7d2c2');
            });
            it('Test 49: RC2-64 short key', () => {
                perform({ name: 'RC2', version: 1, length: 64 }, '88', '0000000000000000', '61a8a244adacccf0');
            });
            it('Test 50: RC2-64 medium key', () => {
                perform({ name: 'RC2', version: 1, length: 64 }, '88bca90e90875a', '0000000000000000', '6ccf4308974c267f');
            });
            it('Test 51: RC2-64 long key', () => {
                perform({ name: 'RC2', version: 1, length: 64 }, '88bca90e90875a7f0f79c384627bafb2', '0000000000000000', '1a807d272bbe5db1');
            });
            it('Test 52: RC2-128', () => {
                perform({ name: 'RC2', version: 1, length: 128 }, '88bca90e90875a7f0f79c384627bafb2', '0000000000000000', '2269552ab0f85ca6');
            });
            it('Test 53: RC2-129', () => {
                perform({ name: 'RC2', version: 1, length: 129 }, '88bca90e90875a7f0f79c384627bafb216f80a6f85920584c42fceb0be255daf1e', '0000000000000000', '5b78d3a43dfff1f1');
            });
        });
    });

});
