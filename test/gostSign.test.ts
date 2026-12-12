import { describe, it, expect } from 'bun:test';
import { gostCrypto, gostEngine } from '../src/index';

describe('GOST Sign', () => {

    const Hex = gostCrypto.coding.Hex;
    const Chars = gostCrypto.coding.Chars;

    function perform(algorithm: any, message: string | ArrayBuffer, privateKeyStr?: string, publicKeyStr?: string, output?: string | boolean) {
        if (algorithm.ukm && typeof algorithm.ukm === 'string') {
            algorithm.ukm = Hex.decode(algorithm.ukm, true);
        } else if (!algorithm.ukm) {
            output = false;
        }

        const cipher = gostEngine.getGostSign(algorithm);
        const data = typeof message === 'string' ? Hex.decode(message, true) : message;

        let privateKey: any;
        let publicKey: any;

        if (!privateKeyStr) {
            const keyPair = cipher.generateKey();
            privateKey = keyPair.privateKey;
            publicKey = keyPair.publicKey;
            output = false;
        } else {
            privateKey = Hex.decode(privateKeyStr!, true);
            publicKey = Hex.decode(publicKeyStr!, true);
        }

        // Sign
        const signature = cipher.sign(privateKey, data);
        let signatureHex: string;
        if (algorithm.procreator === 'SC') {
            signatureHex = (Hex as any).encode(Hex.decode(signature.r.replace('0x', ''), true), true) +
                           (Hex as any).encode(Hex.decode(signature.s.replace('0x', ''), true), true);
        } else {
            signatureHex = Hex.encode(signature, true).toLowerCase();
        }

        if (output && typeof output === 'string') {
            expect(signatureHex).toBe(output.toLowerCase());
        }

        // Verify
        const verified = cipher.verify(publicKey, signature, data);
        expect(verified).toBe(true);
    }

    function performDerive(algorithm: any) {
        const ukmStr = algorithm.ukm;
        const algoCopy = { ...algorithm };
        delete algoCopy.ukm;
        
        const cipherGen = gostEngine.getGostSign(algoCopy);
        const keyPair1 = cipherGen.generateKey();
        const keyPair2 = cipherGen.generateKey();
        
        const privateKey1 = keyPair1.privateKey;
        const publicKey1 = keyPair1.publicKey;
        const privateKey2 = keyPair2.privateKey;
        const publicKey2 = keyPair2.publicKey;

        const algo1 = { ...algoCopy, public: publicKey2 };
        if (ukmStr) algo1.ukm = Hex.decode(ukmStr);
        const cipher1 = gostEngine.getGostSign(algo1);
        const kek1 = Hex.encode(cipher1.deriveKey(privateKey1));

        const algo2 = { ...algoCopy, public: publicKey1 };
        if (ukmStr) algo2.ukm = Hex.decode(ukmStr);
        const cipher2 = gostEngine.getGostSign(algo2);
        const kek2 = Hex.encode(cipher2.deriveKey(privateKey2));

        expect(kek1).toBe(kek2);
    }

    describe('GOST R 34.10-94', () => {
        it('Test 01: basic sign/verify', () => {
            perform({
                name: 'GOST R 34.10',
                version: 1994,
                namedParam: 'S-TEST',
                ukm: '90F3A564439242F5186EBB224C8E223811B7105C64E4F5390807E6362DF4C72A',
            }, '3534454132454236443134453437313943363345374143423445413631454230',
                '3036314538303830343630454235324435324234314132373832433138443046',
                'ee1902a40692d273edc1b5adc55f91128e35f9d165fa9901caf00d27018ba6df324519c11a6e272526589cd6e6a2eddaafe1c3081259be9fcee667a2701f4352',
                '3F0DD5D4400D47C08E4CE505FF7434B6DBF729592E37C74856DAB85115A609553E5F895E276D81D2D52C0763270A458157B784C57ABDBD807BC44FD43A32AC06');
        });
    });

    describe('GOST R 34.10-2012', () => {
        it('Test 01: 256-bit sign/verify', () => {
            perform({
                name: 'GOST R 34.10',
                namedCurve: 'S-256-TEST',
                ukm: '77105C9B20BCD3122823C8CF6FCC7B956DE33814E95B7FE64FED924594DCEAB3',
            }, '2DFBC1B372D89A1188C09C52E0EEC61FCE52032AB1022E8E67ECE6672B043EE5',
                '7A929ADE789BB9BE10ED359DD39A72C11B60961F49397EEE1D19CE9891EC3B28',
                '26F1B489D6701DD185C8413A977B3CBBAF64D1C593D26627DFFB101A87FF77DA7F2B49E270DB6D90D8595BEC458B50C58585BA1D4E9B788F6689DBD8E56FD80B',
                '01456C64BA4642A1653C235A98A60249BCD6D3F746B631DF928014F6C5BF9C4041AA28D2F1AB148280CD9ED56FEDA41974053554A42767B83AD043FD39DC0493');
        });

        it('Test 02: 512-bit sign/verify', () => {
            perform({
                name: 'GOST R 34.10',
                namedCurve: 'T-512-TEST',
                ukm: '359E7F4B1410FEACC570456C6801496946312120B39D019D455986E364F365886748ED7A44B3E794434006011842286212273A6D14CF70EA3AF71BB1AE679F1',
            }, '3754F3CFACC9E0615C4F4A7C4D8DAB531B09B6F9C170C533A71D147035B0C5917184EE536593F4414339976C647C5D5A407ADEDB1D560C4FC6777D2972075B8C',
                'BA6048AADAE241BA40936D47756D7C93091A0E8514669700EE7508E508B102072E8123B2200A0563322DAD2827E2714A2636B7BFD18AADFC62967821FA18DD4',
                '37C7C90CD40B0F5621DC3AC1B751CFA0E2634FA0503B3D52639F5D7FB72AFD61EA199441D943FFE7F0C70A2759A3CDB84C114E1F9339FDF27F35ECA93677BEEC115DC5BC96760C7B48598D8AB9E740D4C4A85A65BE33C1815B5C320C854621DD5A515856D13314AF69BC5B924C8B4DDFF75C45415C1D9DD9DD33612CD530EFE1',
                '1081B394696FFE8E6585E7A9362D26B6325F56778AADBC081C0BFBE933D52FF5823CE288E8C4F362526080DF7F70CE406A6EEB1F56919CB92A9853BDE73E5B4A2F86FA60A081091A23DD795E1E3C689EE512A3C82EE0DCC2643C78EEA8FCACD35492558486B20F1C9EC197C90699850260C93BCBCD9C5C3317E19344E173AE36');
        });

        it('Test 03: sign/verify with free random generator', () => {
            perform({
                name: 'GOST R 34.10',
                namedCurve: 'S-256-TEST',
            }, '2DFBC1B372D89A1188C09C52E0EEC61FCE52032AB1022E8E67ECE6672B043EE5',
                '7A929ADE789BB9BE10ED359DD39A72C11B60961F49397EEE1D19CE9891EC3B28',
                '26F1B489D6701DD185C8413A977B3CBBAF64D1C593D26627DFFB101A87FF77DA7F2B49E270DB6D90D8595BEC458B50C58585BA1D4E9B788F6689DBD8E56FD80B');
        });

        it('Test 04: sign/verify with free key & random generator', () => {
            perform({
                name: 'GOST R 34.10',
                namedCurve: 'S-256-TEST',
            }, '2DFBC1B372D89A1188C09C52E0EEC61FCE52032AB1022E8E67ECE6672B043EE5');
        });

        it('Test 05: GostDigest-94-with-Gost-3410-2001', () => {
            perform({
                name: 'GOST R 34.10',
                namedCurve: 'S-256-TEST',
                hash: {
                    name: 'GOST R 34.11',
                    version: 1994
                }
            }, Chars.decode('Suppose the original message has length = 50 bytes'));
        });

        it('Test 06: GostDigest-2012-with-Gost-3410-2012', () => {
            perform({
                name: 'GOST R 34.10',
                namedCurve: 'T-512-TEST',
                hash: {
                    name: 'GOST R 34.11'
                }
            }, Chars.decode('Се ветри, Стрибожи внуци, веютъ с моря стрелами на храбрыя плъкы Игоревы'));
        });

        describe('Key exchange scenario', () => {
            it('Test 07: deriveKey S-256-TEST', () => {
                performDerive({
                    name: 'GOST R 34.10',
                    namedCurve: 'S-256-TEST',
                    mode: 'DH',
                    ukm: '77105C9B20BCD312'
                });
            });

            it('Test 08: deriveKey X-256-A with hash GOST R 34.11', () => {
                performDerive({
                    name: 'GOST R 34.10',
                    namedCurve: 'X-256-A',
                    mode: 'DH',
                    ukm: '77105C9B20BCD312',
                    hash: {
                        name: 'GOST R 34.11'
                    }
                });
            });

            it('Test 09: deriveKey X-256-A with hash GOST R 34.11-94', () => {
                performDerive({
                    name: 'GOST R 34.10',
                    namedCurve: 'X-256-A',
                    mode: 'DH',
                    ukm: '77105C9B20BCD312',
                    hash: {
                        name: 'GOST R 34.11',
                        version: 1994
                    }
                });
            });
        });
    });
});
