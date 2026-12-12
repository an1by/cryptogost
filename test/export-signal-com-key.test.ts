import { describe, it, expect } from 'bun:test';
import { gostCrypto } from '../src/index';
import fs from 'fs';
import path from 'path';

describe('Signal-COM Key Export', () => {
    function readCryptoOperationData(filePath: string) {
        return new Uint8Array(fs.readFileSync(filePath)).buffer;
    }

    const fixturesPath = path.join(import.meta.dir, 'fixtures', 'signal-com-keys');

    ['2001', '2012'].forEach((year) => {
        it(`should correctly export Signal-COM ${year} key`, async () => {
            const keysPrefix = path.join(fixturesPath, year);
            const keyContainer = new (gostCrypto.keys as any).SignalComPrivateKeyInfo(
                readCryptoOperationData(path.join(keysPrefix, 'keys', '00000001.key')),
                {
                    'mk.db3': readCryptoOperationData(path.join(keysPrefix, 'mk.db3')),
                    'masks.db3': readCryptoOperationData(path.join(keysPrefix, 'masks.db3')),
                    'kek.opq': readCryptoOperationData(path.join(keysPrefix, 'kek.opq'))
                }
            );

            const key = await keyContainer.getKey();
            const expectedPrivateKeyInPem = fs.readFileSync(path.join(keysPrefix, 'keys', '00000001.key.pem'), 'utf8');
            const actualPrivateKeyInPem = key.encode('PEM').replace(/\r/g, '');

            expect(actualPrivateKeyInPem).toBe(expectedPrivateKeyInPem.replace(/\r/g, ''));
        });
    });
});
